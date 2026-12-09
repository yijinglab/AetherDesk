pub mod abr;
pub mod budget;
pub mod packetizer;
pub mod reassembler;
pub mod windowed;

pub use abr::{AbrController, AbrDecision, DynamicResolutionScaler, NetworkTier};
pub use budget::{send_queue_budget_bytes, MIN_SEND_QUEUE_BYTES, SUSTAINED_BACKLOG};
pub use packetizer::{packetize_frame_with_fec, MediaError};
pub use reassembler::{
    FrameReassembler, ReassembledFrame, ReceiverStatsSnapshot, ShardRetransmitCache,
};
pub use windowed::{DeliveryRate, WindowedMin};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_fec_25_percent_shard_loss_recovery() {
        // Simulate a 45 KB encoded IDR frame with non-even tail length
        let original_bitstream: Vec<u8> = (0..45_123usize)
            .map(|i| ((i * 31 + 7) & 0xFF) as u8)
            .collect();

        let datagrams = packetize_frame_with_fec(
            &original_bitstream,
            1,
            42,
            888_999,
            true,
            false,
            false,
            1200,
            0.35,
        )
        .unwrap();

        assert!(datagrams.len() > 40);

        let mut reassembler = FrameReassembler::new(4);
        let mut recovered: Option<ReassembledFrame> = None;

        // Drop every 4th datagram (25% packet loss across both original and parity shards)
        for (i, dgram) in datagrams.into_iter().enumerate() {
            if i % 4 == 0 {
                continue;
            }
            if let Some(frame) = reassembler.push_datagram(dgram).unwrap() {
                recovered = Some(frame);
                break;
            }
        }

        let frame = recovered.expect("RS-FEC should recover frame despite 25% shard loss");
        assert_eq!(frame.frame_seq, 42);
        assert!(frame.is_keyframe);
        assert_eq!(frame.bitstream.as_ref(), original_bitstream.as_slice());
    }

    #[test]
    fn test_abr_congestion_and_recovery_response() {
        let mut abr = AbrController::new(8_000, 60);
        let calm = abr.on_feedback(0, 1_500);
        assert!(calm.target_bitrate_kbps >= 8_000);
        assert_eq!(calm.max_fps, 60);

        // Inject heavy queuing delay (25ms) + 12% packet loss (120 permille). A single sample is
        // intentionally ignored (stale-timestamp guard); sustained congestion must back off.
        let mut congested = abr.on_feedback(120, 25_000);
        for _ in 0..3 {
            congested = abr.on_feedback(120, 25_000);
        }
        assert!(congested.target_bitrate_kbps < 8_000);
        assert!(congested.fec_redundancy_ratio >= 0.18);
    }

    #[test]
    fn test_single_stale_queuing_sample_does_not_cut_bitrate() {
        let mut abr = AbrController::new(20_000, 60);
        let baseline = abr.on_feedback(0, 1_000).target_bitrate_kbps;
        // One idle-flush frame with a stale capture timestamp reports 40ms queuing delay.
        let spike = abr.on_feedback(0, 40_000);
        assert_eq!(
            spike.target_bitrate_kbps, baseline,
            "single stale sample must not reduce encoder bitrate"
        );
        let recovered = abr.on_feedback(0, 1_000);
        assert!(recovered.target_bitrate_kbps >= baseline);
    }

    #[test]
    fn test_compact_single_shard_pframe_fec_recovery() {
        let tiny_pframe: Vec<u8> = (0..241usize).map(|i| ((i * 17 + 3) & 0xFF) as u8).collect();
        let datagrams = packetize_frame_with_fec(&tiny_pframe, 1, 9, 12_345, false, false, false, 1200, 0.20).unwrap();
        assert_eq!(datagrams.len(), 2, "1 original + 1 parity shard");
        assert!(datagrams[0].len() < 300, "compact shard was {}", datagrams[0].len());

        let mut reassembler = FrameReassembler::new(4);
        // Drop original shard [0], feed only parity shard [1]
        let recovered = reassembler
            .push_datagram(datagrams[1].clone())
            .unwrap()
            .expect("single-shard P-frame should recover from parity shard alone");
        assert_eq!(recovered.bitstream.as_ref(), tiny_pframe.as_slice());
    }

    #[test]
    fn test_synthetic_flag_survives_fec_roundtrip() {
        let bitstream: Vec<u8> = (0..5_000usize).map(|i| (i & 0xFF) as u8).collect();
        let datagrams = packetize_frame_with_fec(
            &bitstream, 1, 7, 42, false, false, true, 1200, 0.25,
        )
        .unwrap();
        let mut reassembler = FrameReassembler::new(4);
        // Drop the first original shard so FEC recovery is exercised too.
        let mut recovered = None;
        for (i, dgram) in datagrams.into_iter().enumerate() {
            if i == 0 {
                continue;
            }
            if let Some(frame) = reassembler.push_datagram(dgram).unwrap() {
                recovered = Some(frame);
            }
        }
        let frame = recovered.expect("frame should reassemble");
        assert!(frame.is_synthetic, "synthetic flag must survive FEC recovery");
        assert_eq!(frame.bitstream.as_ref(), bitstream.as_slice());
    }

    #[test]
    fn test_rs_aware_selective_nack_recovers_burst_loss_beyond_fec_without_idr() {
        // 48 KB 4K P-frame (~41 data shards + 3 parity shards @ 5% LAN FEC).
        let payload: Vec<u8> = (0..48_321usize)
            .map(|i| ((i * 53 + 19) & 0xFF) as u8)
            .collect();
        let dgrams =
            packetize_frame_with_fec(&payload, 1, 100, 50_000, false, false, false, 1200, 0.05)
                .unwrap();
        let mut cache = ShardRetransmitCache::new(16);
        cache.insert(100, &dgrams);

        let mut reassembler = FrameReassembler::new(16);
        // Drop 7 consecutive shards (3..=9) — well beyond the 3 parity shards!
        for (idx, d) in dgrams.iter().enumerate() {
            if (3..=9).contains(&idx) {
                continue;
            }
            assert!(reassembler.push_datagram_at(d.clone(), 51_000).unwrap().is_none());
        }

        // Poll NACK after 3ms: shortfall is 4 shards, so RS-aware NACK asks for only 5 shards (4 + 1)!
        let nacks = reassembler.poll_nack_requests(54_000, 2_500);
        assert_eq!(nacks.len(), 1);
        assert_eq!(nacks[0].frame_seq, 100);
        assert_eq!(nacks[0].missing_shards.len(), 5);
        // Duplicate poll emits nothing (one-shot guard).
        assert!(reassembler.poll_nack_requests(55_000, 2_500).is_empty());

        let retransmitted = cache.take_retransmits(&nacks[0]);
        assert_eq!(retransmitted.len(), 5);
        // Sender at-most-once guard blocks duplicate NACK amplification.
        assert!(cache.take_retransmits(&nacks[0]).is_empty());

        let mut recovered = None;
        for pkt in retransmitted {
            if let Some(f) = reassembler.push_datagram_at(pkt, 55_500).unwrap() {
                recovered = Some(f);
                break;
            }
        }
        let frame = recovered.expect("RS + Selective NACK must recover 4K P-frame in 1 RTT");
        assert_eq!(frame.frame_seq, 100);
        assert_eq!(frame.bitstream.as_ref(), payload.as_slice());
    }
}
