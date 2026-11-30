pub mod abr;
pub mod packetizer;
pub mod reassembler;

pub use abr::{AbrController, AbrDecision};
pub use packetizer::{packetize_frame_with_fec, MediaError};
pub use reassembler::{FrameReassembler, ReassembledFrame, ReceiverStatsSnapshot};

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

        // Inject heavy queuing delay (25ms) + 12% packet loss (120 permille)
        let congested = abr.on_feedback(120, 25_000);
        assert!(congested.target_bitrate_kbps < 8_000);
        assert!(congested.fec_redundancy_ratio >= 0.18);
    }

    #[test]
    fn test_compact_single_shard_pframe_fec_recovery() {
        let tiny_pframe: Vec<u8> = (0..241usize).map(|i| ((i * 17 + 3) & 0xFF) as u8).collect();
        let datagrams = packetize_frame_with_fec(&tiny_pframe, 1, 9, 12_345, false, false, 1200, 0.20).unwrap();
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
}
