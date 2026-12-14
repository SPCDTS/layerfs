//! Bounded, lock-free latency histogram regression tests.
use layerfs_telemetry::histogram::{
    bucket_for_us, bucket_upper_us, AtomicLatencyHistogram, LatencySnapshot, LatencySummary,
    LATENCY_BUCKETS,
};

#[test]
fn bucket_mapping_covers_sub_microsecond_to_overflow() {
    assert_eq!(bucket_for_us(0), 0);
    assert_eq!(bucket_for_us(3), 3);
    assert_eq!(bucket_for_us(4), 4);
    assert_eq!(bucket_for_us(7), 7);
    assert_eq!(bucket_for_us(8), 8);
    assert_eq!(bucket_for_us(10), 9);
    assert_eq!(bucket_for_us(u64::MAX / 1000), LATENCY_BUCKETS - 1);
    for idx in 1..LATENCY_BUCKETS {
        assert!(bucket_upper_us(idx) > bucket_upper_us(idx - 1));
    }
}

#[test]
fn histogram_summary_delta_and_accumulate() {
    let h1 = AtomicLatencyHistogram::new();
    assert_eq!(h1.snapshot().summary(), LatencySummary::default());
    for us in 1..=100 {
        h1.record_ns(us * 1_000);
    }
    let s1 = h1.snapshot();
    let sum1 = s1.summary();
    assert_eq!(sum1.count, 100);
    assert_eq!(sum1.min_ns, 1_000);
    assert_eq!(sum1.max_ns, 100_000);
    assert!((48..=56).contains(&sum1.p50_us), "p50={}", sum1.p50_us);
    assert!((92..=104).contains(&sum1.p95_us), "p95={}", sum1.p95_us);
    assert!((96..=104).contains(&sum1.p99_us), "p99={}", sum1.p99_us);

    for us in 1001..=1020 {
        h1.record_ns(us * 1_000);
    }
    let s2 = h1.snapshot();
    let delta = s2.since(&s1).summary();
    assert_eq!(delta.count, 20);
    assert!(delta.min_ns >= 800_000 && delta.min_ns <= 1_001_000);
    assert!(delta.max_ns >= 1_000_000 && delta.max_ns <= 1_100_000);
    assert!(delta.p50_us >= 1_000 && delta.p50_us <= 1_100);

    let mut acc = LatencySnapshot::default();
    acc.accumulate(&s1);
    acc.accumulate(&s2.since(&s1));
    assert_eq!(acc.count, 120);
    assert_eq!(acc.sum_ns, s2.sum_ns);

    // Overflow bucket (> 33.554432 s) must not be capped at bucket_upper_us(LAST) when
    // before.count > 0.
    h1.record_ns(40_000_000_000);
    h1.record_ns(60_000_000_000);
    let s3 = h1.snapshot();
    let overflow_delta = s3.since(&s2);
    assert_eq!(overflow_delta.count, 2);
    assert!(overflow_delta.min_ns <= overflow_delta.max_ns);
    assert_eq!(overflow_delta.max_ns, 60_000_000_000);
    assert!(overflow_delta.summary().p95_us >= 40_000_000);
}
