"""
test_kafka_health.py — Tests for Kafka broker health check and consumer lag monitoring.
Covers: broker connectivity, consumer lag thresholds, health scoring, report structure.
"""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

from kafka_health import (
    BrokerMetrics,
    BrokerState,
    ClusterHealthReport,
    ConsumerGroupLag,
    HealthScore,
    KafkaHealthChecker,
    TopicHealth,
)


@pytest.fixture
def checker():
    return KafkaHealthChecker(
        bootstrap_servers=["kafka-0:9094", "kafka-1:9094", "kafka-2:9094"],
        cluster_name="test-cluster",
        use_msk=False,
    )


# ──────────────────────────────────────────────────────────
# Broker Metrics Tests
# ──────────────────────────────────────────────────────────

class TestBrokerMetrics:
    def test_get_broker_metrics_returns_object(self, checker):
        """get_broker_metrics should return a BrokerMetrics instance."""
        metrics = checker.get_broker_metrics(0)
        assert isinstance(metrics, BrokerMetrics)

    def test_broker_metrics_fields_populated(self, checker):
        """All BrokerMetrics fields should be populated."""
        metrics = checker.get_broker_metrics(0)
        assert metrics.broker_id == 0
        assert metrics.host != ""
        assert metrics.port == 9094
        assert isinstance(metrics.state, BrokerState)
        assert metrics.topics_count > 0
        assert metrics.partitions_count > 0

    def test_broker_0_is_controller(self, checker):
        """Broker 0 is configured as controller."""
        metrics = checker.get_broker_metrics(0)
        assert metrics.is_controller is True

    def test_broker_1_is_not_controller(self, checker):
        """Broker 1 is not controller."""
        metrics = checker.get_broker_metrics(1)
        assert metrics.is_controller is False

    def test_invalid_broker_raises_error(self, checker):
        """Invalid broker ID should raise ValueError."""
        with pytest.raises(ValueError):
            checker.get_broker_metrics(99)

    def test_broker_state_is_active_default(self, checker):
        """All brokers should default to ACTIVE state."""
        for broker_id in [0, 1, 2]:
            metrics = checker.get_broker_metrics(broker_id)
            assert metrics.state == BrokerState.ACTIVE

    def test_broker_metrics_resource_usage_in_range(self, checker):
        """Resource usage metrics should be within valid ranges."""
        metrics = checker.get_broker_metrics(0)
        assert 0 <= metrics.heap_memory_used_pct <= 100
        assert 0 <= metrics.disk_used_pct <= 100
        assert 0 <= metrics.request_handler_pool_idle_pct <= 100


# ──────────────────────────────────────────────────────────
# Consumer Lag Tests
# ──────────────────────────────────────────────────────────

class TestConsumerLag:
    def test_get_consumer_group_lag_returns_list(self, checker):
        """Consumer lag should return a list of ConsumerGroupLag entries."""
        lags = checker.get_consumer_group_lag("sports-api-consumer")
        assert isinstance(lags, list)
        assert len(lags) > 0

    def test_lag_entries_have_required_fields(self, checker):
        """Each lag entry should have all required fields."""
        lags = checker.get_consumer_group_lag("analytics-processor")
        for lag in lags:
            assert isinstance(lag, ConsumerGroupLag)
            assert lag.consumer_group == "analytics-processor"
            assert lag.topic != ""
            assert lag.partition >= 0
            assert lag.lag >= 0
            assert lag.log_end_offset >= lag.current_offset

    def test_lag_calculation_correct(self, checker):
        """lag should equal log_end_offset - current_offset."""
        lags = checker.get_consumer_group_lag("sports-api-consumer")
        for lag in lags:
            assert lag.lag == lag.log_end_offset - lag.current_offset

    def test_lag_percentage_calculation(self, checker):
        """lag_percentage property should be computed correctly."""
        lag = ConsumerGroupLag(
            consumer_group="test-group",
            topic="test-topic",
            partition=0,
            current_offset=9000,
            log_end_offset=10000,
            lag=1000,
        )
        assert lag.lag_percentage == pytest.approx(10.0)

    def test_lag_percentage_zero_offset(self):
        """Zero log_end_offset should return 0% lag."""
        lag = ConsumerGroupLag(
            consumer_group="g", topic="t", partition=0,
            current_offset=0, log_end_offset=0, lag=0,
        )
        assert lag.lag_percentage == 0.0

    def test_total_consumer_lag_is_sum(self, checker):
        """Total lag should equal sum of all partition lags."""
        total = checker.get_total_consumer_lag("sports-api-consumer")
        lags = checker.get_consumer_group_lag("sports-api-consumer")
        expected = sum(l.lag for l in lags)
        assert total == expected


# ──────────────────────────────────────────────────────────
# Lag Threshold Tests
# ──────────────────────────────────────────────────────────

class TestLagThresholds:
    def test_lag_below_warning_no_alert(self, checker):
        """Lag below warning threshold should not alert."""
        lag = ConsumerGroupLag(
            consumer_group="test-group",
            topic="sports.events.live",
            partition=0,
            current_offset=1000,
            log_end_offset=1050,
            lag=50,
        )
        result = checker.check_lag_threshold(lag)
        assert result["alert_level"] is None
        assert result["breached"] is False

    def test_lag_at_warning_threshold(self, checker):
        """Lag at warning threshold should trigger WARNING alert."""
        lag = ConsumerGroupLag(
            consumer_group="test-group",
            topic="sports.events.live",
            partition=0,
            current_offset=1000,
            log_end_offset=1100,
            lag=100,
        )
        result = checker.check_lag_threshold(lag)
        assert result["alert_level"] == "WARNING"
        assert result["breached"] is True

    def test_lag_at_critical_threshold(self, checker):
        """Lag at critical threshold should trigger CRITICAL alert."""
        lag = ConsumerGroupLag(
            consumer_group="test-group",
            topic="sports.events.live",
            partition=0,
            current_offset=1000,
            log_end_offset=1500,
            lag=500,
        )
        result = checker.check_lag_threshold(lag)
        assert result["alert_level"] == "CRITICAL"
        assert result["breached"] is True

    def test_default_topic_thresholds(self, checker):
        """Unknown topics should use default thresholds."""
        lag = ConsumerGroupLag(
            consumer_group="test-group",
            topic="unknown.topic.xyz",
            partition=0,
            current_offset=0,
            log_end_offset=100,
            lag=100,
        )
        result = checker.check_lag_threshold(lag)
        assert result["threshold_warning"] == 5000
        assert result["threshold_critical"] == 20000


# ──────────────────────────────────────────────────────────
# Health Score Tests
# ──────────────────────────────────────────────────────────

class TestHealthScore:
    def test_healthy_cluster_score(self, checker):
        """All active brokers, no lag = HEALTHY score."""
        broker_metrics = [checker.get_broker_metrics(i) for i in range(3)]
        consumer_lags = checker.get_consumer_group_lag("sports-api-consumer")
        topic_health = [checker.get_topic_health(t) for t in checker.SPORTS_PLATFORM_TOPICS[:3]]
        score, alerts = checker.calculate_cluster_health_score(
            broker_metrics, consumer_lags, topic_health
        )
        assert 0 <= score <= 100

    def test_offline_broker_reduces_score(self, checker):
        """Taking a broker offline should reduce health score."""
        # Baseline score
        broker_metrics_healthy = [checker.get_broker_metrics(i) for i in range(3)]
        lags = checker.get_consumer_group_lag("sports-api-consumer")
        topics = [checker.get_topic_health(t) for t in checker.SPORTS_PLATFORM_TOPICS[:3]]
        score_healthy, _ = checker.calculate_cluster_health_score(broker_metrics_healthy, lags, topics)

        # Simulate broker failure
        checker.simulate_broker_failure(1)
        broker_metrics_failed = [checker.get_broker_metrics(i) for i in range(3)]
        score_failed, alerts = checker.calculate_cluster_health_score(broker_metrics_failed, lags, topics)

        # Restore
        checker.simulate_broker_recovery(1)

        assert score_failed < score_healthy
        assert any(a["type"] == "BROKER_DOWN" for a in alerts)

    def test_health_status_mapping(self, checker):
        """Score-to-status mapping should be correct."""
        assert checker.determine_health_status(95) == HealthScore.HEALTHY
        assert checker.determine_health_status(80) == HealthScore.DEGRADED
        assert checker.determine_health_status(60) == HealthScore.UNHEALTHY
        assert checker.determine_health_status(30) == HealthScore.CRITICAL

    def test_score_clamped_to_100(self, checker):
        """Health score should never exceed 100."""
        broker_metrics = [checker.get_broker_metrics(i) for i in range(3)]
        score, _ = checker.calculate_cluster_health_score(broker_metrics, [], [])
        assert score <= 100.0

    def test_score_never_negative(self, checker):
        """Health score should never go below 0."""
        checker.simulate_broker_failure(0)
        checker.simulate_broker_failure(1)
        checker.simulate_broker_failure(2)
        broker_metrics = [checker.get_broker_metrics(i) for i in range(3)]
        score, _ = checker.calculate_cluster_health_score(broker_metrics, [], [])
        assert score >= 0.0
        # Restore
        for i in range(3):
            checker.simulate_broker_recovery(i)


# ──────────────────────────────────────────────────────────
# Full Health Check Tests
# ──────────────────────────────────────────────────────────

class TestFullHealthCheck:
    def test_run_health_check_returns_report(self, checker):
        """run_health_check should return ClusterHealthReport."""
        report = checker.run_health_check()
        assert isinstance(report, ClusterHealthReport)

    def test_report_cluster_name(self, checker):
        """Report cluster name should match."""
        report = checker.run_health_check()
        assert report.cluster_name == "test-cluster"

    def test_report_has_timestamp(self, checker):
        """Report should have a valid timestamp."""
        report = checker.run_health_check()
        assert isinstance(report.timestamp, datetime)

    def test_report_has_broker_metrics(self, checker):
        """Report should include broker metrics."""
        report = checker.run_health_check()
        assert len(report.broker_metrics) == 3

    def test_report_has_consumer_lag(self, checker):
        """Report should include consumer lag entries."""
        report = checker.run_health_check()
        assert len(report.consumer_lag) > 0

    def test_report_has_topic_health(self, checker):
        """Report should include topic health."""
        report = checker.run_health_check()
        assert len(report.topic_health) == len(checker.SPORTS_PLATFORM_TOPICS)

    def test_report_score_in_range(self, checker):
        """Overall score should be between 0 and 100."""
        report = checker.run_health_check()
        assert 0 <= report.overall_score <= 100

    def test_report_health_status_valid(self, checker):
        """Health status should be a valid HealthScore enum."""
        report = checker.run_health_check()
        assert isinstance(report.health_status, HealthScore)
