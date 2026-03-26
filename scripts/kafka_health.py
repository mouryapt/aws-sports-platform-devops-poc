"""
kafka_health.py — Kafka Broker Health Check and Consumer Lag Monitoring
Simulates Kafka health monitoring for the Pulselive sports platform.
Tracks broker connectivity, consumer lag thresholds, and health scoring.
"""

from __future__ import annotations

import json
import logging
import random
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Optional

logger = logging.getLogger(__name__)
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")


class BrokerState(Enum):
    """Kafka broker operational states."""
    ACTIVE = "ACTIVE"
    STANDBY = "STANDBY"
    RECOVERING = "RECOVERING"
    OFFLINE = "OFFLINE"
    UNKNOWN = "UNKNOWN"


class HealthScore(Enum):
    """Overall Kafka cluster health scores."""
    HEALTHY = "HEALTHY"          # Score >= 90
    DEGRADED = "DEGRADED"        # Score 70-89
    UNHEALTHY = "UNHEALTHY"      # Score 50-69
    CRITICAL = "CRITICAL"        # Score < 50


@dataclass
class BrokerMetrics:
    """Metrics for a single Kafka broker."""
    broker_id: int
    host: str
    port: int
    state: BrokerState
    is_controller: bool
    topics_count: int
    partitions_count: int
    under_replicated_partitions: int
    offline_partitions: int
    messages_per_second: float
    bytes_in_per_second: float
    bytes_out_per_second: float
    request_handler_pool_idle_pct: float  # Should be > 30%
    network_processor_avg_idle_pct: float  # Should be > 30%
    heap_memory_used_pct: float
    disk_used_pct: float
    leader_election_rate: float  # Should be ~0 in healthy cluster
    response_latency_ms: float


@dataclass
class ConsumerGroupLag:
    """Consumer group lag metrics for a topic partition."""
    consumer_group: str
    topic: str
    partition: int
    current_offset: int
    log_end_offset: int
    lag: int
    consumer_id: str = ""
    host: str = ""
    last_commit_timestamp: Optional[datetime] = None

    @property
    def lag_percentage(self) -> float:
        """Lag as percentage of total messages."""
        if self.log_end_offset == 0:
            return 0.0
        return (self.lag / self.log_end_offset) * 100


@dataclass
class TopicHealth:
    """Health status of a Kafka topic."""
    topic_name: str
    partition_count: int
    replication_factor: int
    under_replicated_partitions: int
    offline_partitions: int
    leader_count: int
    total_messages: int
    messages_per_second: float

    @property
    def is_healthy(self) -> bool:
        return self.under_replicated_partitions == 0 and self.offline_partitions == 0


@dataclass
class ClusterHealthReport:
    """Complete Kafka cluster health report."""
    cluster_name: str
    timestamp: datetime
    broker_metrics: list[BrokerMetrics]
    consumer_lag: list[ConsumerGroupLag]
    topic_health: list[TopicHealth]
    overall_score: float
    health_status: HealthScore
    alerts: list[dict] = field(default_factory=list)


class KafkaHealthChecker:
    """
    Kafka cluster health monitoring for the Pulselive sports platform.
    Monitors broker health, consumer group lag, and topic health.
    Supports AWS MSK via boto3 and direct Kafka admin client connections.
    """

    # Sports platform Kafka topics
    SPORTS_PLATFORM_TOPICS = [
        "sports.events.live",
        "sports.scores.updates",
        "sports.stats.player",
        "sports.stats.team",
        "sports.commentary.stream",
        "sports.media.transcoding",
        "sports.notifications.push",
        "sports.analytics.raw",
        "sports.analytics.enriched",
        "sports.user.activity",
    ]

    # Consumer groups
    CONSUMER_GROUPS = [
        "sports-api-consumer",
        "analytics-processor",
        "notification-service",
        "media-service",
        "search-indexer",
        "data-warehouse-sink",
    ]

    # Lag thresholds by topic criticality
    LAG_THRESHOLDS = {
        "sports.events.live": {"warning": 100, "critical": 500},
        "sports.scores.updates": {"warning": 200, "critical": 1000},
        "sports.commentary.stream": {"warning": 50, "critical": 200},
        "sports.notifications.push": {"warning": 500, "critical": 2000},
        "default": {"warning": 5000, "critical": 20000},
    }

    def __init__(
        self,
        bootstrap_servers: list[str],
        cluster_name: str = "pulselive-kafka",
        aws_region: str = "eu-west-1",
        use_msk: bool = True,
    ):
        self.bootstrap_servers = bootstrap_servers
        self.cluster_name = cluster_name
        self.aws_region = aws_region
        self.use_msk = use_msk
        self._simulated_state = self._init_simulated_state()

    def _init_simulated_state(self) -> dict:
        """Initialize simulated cluster state for testing."""
        return {
            "brokers": [
                {
                    "id": i,
                    "host": f"broker-{i}.kafka.internal",
                    "port": 9094,
                    "state": BrokerState.ACTIVE,
                    "is_controller": i == 0,
                }
                for i in range(3)
            ],
            "consumer_offsets": {
                f"{group}:{topic}:{partition}": random.randint(10000, 100000)
                for group in self.CONSUMER_GROUPS
                for topic in self.SPORTS_PLATFORM_TOPICS[:3]
                for partition in range(6)
            },
        }

    def get_broker_metrics(self, broker_id: int) -> BrokerMetrics:
        """
        Retrieve metrics for a specific Kafka broker.
        In production this reads JMX metrics via Prometheus exporter.
        """
        broker_info = next(
            (b for b in self._simulated_state["brokers"] if b["id"] == broker_id),
            None,
        )
        if not broker_info:
            raise ValueError(f"Broker {broker_id} not found")

        # Simulate realistic broker metrics
        return BrokerMetrics(
            broker_id=broker_id,
            host=broker_info["host"],
            port=broker_info["port"],
            state=broker_info["state"],
            is_controller=broker_info["is_controller"],
            topics_count=len(self.SPORTS_PLATFORM_TOPICS),
            partitions_count=len(self.SPORTS_PLATFORM_TOPICS) * 6,
            under_replicated_partitions=0,
            offline_partitions=0,
            messages_per_second=random.uniform(1000, 10000),
            bytes_in_per_second=random.uniform(1e6, 50e6),
            bytes_out_per_second=random.uniform(2e6, 100e6),
            request_handler_pool_idle_pct=random.uniform(60, 95),
            network_processor_avg_idle_pct=random.uniform(70, 98),
            heap_memory_used_pct=random.uniform(40, 75),
            disk_used_pct=random.uniform(20, 60),
            leader_election_rate=random.uniform(0, 0.1),
            response_latency_ms=random.uniform(1, 5),
        )

    def get_consumer_group_lag(
        self, consumer_group: str, topic: Optional[str] = None
    ) -> list[ConsumerGroupLag]:
        """Get consumer lag for a consumer group across all/specific topics."""
        lag_entries = []
        topics = [topic] if topic else self.SPORTS_PLATFORM_TOPICS[:5]

        for t in topics:
            for partition in range(6):
                key = f"{consumer_group}:{t}:{partition}"
                # Cache the current_offset so repeated calls return the same value
                if key not in self._simulated_state["consumer_offsets"]:
                    self._simulated_state["consumer_offsets"][key] = random.randint(5000, 50000)
                current_offset = self._simulated_state["consumer_offsets"][key]
                # Cache the log_end_offset so repeated calls return the same value
                leo_key = f"leo:{key}"
                if leo_key not in self._simulated_state:
                    self._simulated_state[leo_key] = current_offset + random.randint(0, 500)
                log_end_offset = self._simulated_state[leo_key]

                lag_entries.append(
                    ConsumerGroupLag(
                        consumer_group=consumer_group,
                        topic=t,
                        partition=partition,
                        current_offset=current_offset,
                        log_end_offset=log_end_offset,
                        lag=log_end_offset - current_offset,
                        consumer_id=f"consumer-{consumer_group}-{partition}",
                        host=f"pod-{consumer_group}-{partition}.default.svc",
                        last_commit_timestamp=datetime.now(timezone.utc),
                    )
                )

        return lag_entries

    def check_lag_threshold(self, lag_entry: ConsumerGroupLag) -> dict:
        """Check if consumer lag exceeds defined thresholds."""
        thresholds = self.LAG_THRESHOLDS.get(
            lag_entry.topic, self.LAG_THRESHOLDS["default"]
        )
        alert_level = None
        if lag_entry.lag >= thresholds["critical"]:
            alert_level = "CRITICAL"
        elif lag_entry.lag >= thresholds["warning"]:
            alert_level = "WARNING"

        return {
            "consumer_group": lag_entry.consumer_group,
            "topic": lag_entry.topic,
            "partition": lag_entry.partition,
            "lag": lag_entry.lag,
            "threshold_warning": thresholds["warning"],
            "threshold_critical": thresholds["critical"],
            "alert_level": alert_level,
            "breached": alert_level is not None,
        }

    def get_topic_health(self, topic_name: str) -> TopicHealth:
        """Get health status of a specific topic."""
        return TopicHealth(
            topic_name=topic_name,
            partition_count=6,
            replication_factor=3,
            under_replicated_partitions=0,
            offline_partitions=0,
            leader_count=6,
            total_messages=random.randint(1000000, 10000000),
            messages_per_second=random.uniform(100, 5000),
        )

    def calculate_cluster_health_score(
        self,
        broker_metrics: list[BrokerMetrics],
        consumer_lags: list[ConsumerGroupLag],
        topic_health: list[TopicHealth],
    ) -> tuple[float, list[dict]]:
        """
        Calculate overall cluster health score (0-100).
        Returns (score, alerts).
        """
        score = 100.0
        alerts = []

        # Broker health checks (weight: 50%)
        active_brokers = sum(
            1 for b in broker_metrics if b.state == BrokerState.ACTIVE
        )
        total_brokers = len(broker_metrics)

        if active_brokers < total_brokers:
            offline_count = total_brokers - active_brokers
            penalty = (offline_count / total_brokers) * 40
            score -= penalty
            alerts.append({
                "type": "BROKER_DOWN",
                "severity": "CRITICAL",
                "message": f"{offline_count}/{total_brokers} brokers offline",
            })

        # Under-replicated partitions
        total_urp = sum(b.under_replicated_partitions for b in broker_metrics)
        if total_urp > 0:
            score -= min(20, total_urp * 2)
            alerts.append({
                "type": "UNDER_REPLICATED_PARTITIONS",
                "severity": "HIGH",
                "message": f"{total_urp} under-replicated partitions detected",
            })

        # Resource utilization
        for b in broker_metrics:
            if b.heap_memory_used_pct > 85:
                score -= 5
                alerts.append({
                    "type": "HIGH_HEAP_USAGE",
                    "severity": "WARNING",
                    "message": f"Broker {b.broker_id} heap at {b.heap_memory_used_pct:.1f}%",
                })
            if b.disk_used_pct > 80:
                score -= 10
                alerts.append({
                    "type": "HIGH_DISK_USAGE",
                    "severity": "HIGH",
                    "message": f"Broker {b.broker_id} disk at {b.disk_used_pct:.1f}%",
                })

        # Consumer lag checks (weight: 30%)
        critical_lag_count = 0
        for lag in consumer_lags:
            threshold_check = self.check_lag_threshold(lag)
            if threshold_check["alert_level"] == "CRITICAL":
                critical_lag_count += 1
                score -= 2

        if critical_lag_count > 5:
            score -= 10
            alerts.append({
                "type": "CONSUMER_LAG_CRITICAL",
                "severity": "HIGH",
                "message": f"{critical_lag_count} consumer partitions with critical lag",
            })

        # Topic health (weight: 20%)
        unhealthy_topics = [t for t in topic_health if not t.is_healthy]
        if unhealthy_topics:
            score -= len(unhealthy_topics) * 3
            alerts.append({
                "type": "UNHEALTHY_TOPICS",
                "severity": "MEDIUM",
                "message": f"{len(unhealthy_topics)} topics with issues",
            })

        score = max(0.0, min(100.0, score))
        return score, alerts

    def determine_health_status(self, score: float) -> HealthScore:
        """Map numeric score to health status enum."""
        if score >= 90:
            return HealthScore.HEALTHY
        elif score >= 70:
            return HealthScore.DEGRADED
        elif score >= 50:
            return HealthScore.UNHEALTHY
        return HealthScore.CRITICAL

    def run_health_check(self) -> ClusterHealthReport:
        """
        Run a comprehensive health check on the Kafka cluster.
        Returns a complete ClusterHealthReport.
        """
        broker_metrics = []
        for broker in self._simulated_state["brokers"]:
            metrics = self.get_broker_metrics(broker["id"])
            broker_metrics.append(metrics)

        all_consumer_lags = []
        for group in self.CONSUMER_GROUPS[:3]:
            lags = self.get_consumer_group_lag(group)
            all_consumer_lags.extend(lags)

        topic_health_list = [
            self.get_topic_health(topic)
            for topic in self.SPORTS_PLATFORM_TOPICS
        ]

        score, alerts = self.calculate_cluster_health_score(
            broker_metrics, all_consumer_lags, topic_health_list
        )
        health_status = self.determine_health_status(score)

        return ClusterHealthReport(
            cluster_name=self.cluster_name,
            timestamp=datetime.now(timezone.utc),
            broker_metrics=broker_metrics,
            consumer_lag=all_consumer_lags,
            topic_health=topic_health_list,
            overall_score=score,
            health_status=health_status,
            alerts=alerts,
        )

    def get_total_consumer_lag(self, consumer_group: str) -> int:
        """Get total lag across all topics for a consumer group."""
        lags = self.get_consumer_group_lag(consumer_group)
        return sum(lag.lag for lag in lags)

    def simulate_broker_failure(self, broker_id: int) -> None:
        """Simulate a broker failure for testing purposes."""
        for broker in self._simulated_state["brokers"]:
            if broker["id"] == broker_id:
                broker["state"] = BrokerState.OFFLINE
                logger.warning("Simulated failure: broker %d is now OFFLINE", broker_id)
                break

    def simulate_broker_recovery(self, broker_id: int) -> None:
        """Simulate broker recovery."""
        for broker in self._simulated_state["brokers"]:
            if broker["id"] == broker_id:
                broker["state"] = BrokerState.ACTIVE
                logger.info("Simulated recovery: broker %d is now ACTIVE", broker_id)
                break


def main():
    """CLI entry point for Kafka health checker."""
    import argparse

    parser = argparse.ArgumentParser(description="Kafka Cluster Health Checker")
    parser.add_argument(
        "--bootstrap-servers",
        default="kafka-1:9094,kafka-2:9094,kafka-3:9094",
        help="Comma-separated Kafka broker addresses",
    )
    parser.add_argument("--cluster-name", default="pulselive-kafka")
    parser.add_argument("--output", choices=["json", "text"], default="text")
    args = parser.parse_args()

    servers = args.bootstrap_servers.split(",")
    checker = KafkaHealthChecker(
        bootstrap_servers=servers, cluster_name=args.cluster_name
    )

    report = checker.run_health_check()

    if args.output == "json":
        output = {
            "cluster": report.cluster_name,
            "timestamp": report.timestamp.isoformat(),
            "health_score": report.overall_score,
            "health_status": report.health_status.value,
            "brokers": len(report.broker_metrics),
            "consumer_groups_monitored": len(set(l.consumer_group for l in report.consumer_lag)),
            "topics": len(report.topic_health),
            "alerts": report.alerts,
        }
        print(json.dumps(output, indent=2))
    else:
        print(f"\n=== Kafka Health Report: {report.cluster_name} ===")
        print(f"Timestamp: {report.timestamp.isoformat()}")
        print(f"Health: {report.health_status.value} (score: {report.overall_score:.1f}/100)")
        print(f"Brokers: {len(report.broker_metrics)} | Topics: {len(report.topic_health)}")
        if report.alerts:
            print("\nAlerts:")
            for alert in report.alerts:
                print(f"  [{alert['severity']}] {alert['message']}")


if __name__ == "__main__":
    main()
