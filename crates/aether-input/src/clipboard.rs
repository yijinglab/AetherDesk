//! Text clipboard bridge used by both Host and Viewer for `ControlMessage::ClipboardText` sync.

use aether_proto::MAX_CLIPBOARD_TEXT_BYTES;
use std::{sync::mpsc, thread, time::Duration};

const POLL_INTERVAL: Duration = Duration::from_millis(300);

/// Owns a dedicated clipboard thread.
///
/// Local text changes are reported through the callback passed to [`ClipboardBridge::spawn`];
/// text received from the peer is written with [`ClipboardBridge::apply_remote`]. Text written by
/// `apply_remote` is remembered so it is not echoed back to the peer. Only changes made after the
/// bridge starts are reported. Dropping the bridge stops the thread.
pub struct ClipboardBridge {
    apply_tx: mpsc::Sender<String>,
}

impl ClipboardBridge {
    /// Starts the clipboard thread. `on_local_change` returns `false` to stop the bridge,
    /// for example when the session's control stream has closed.
    pub fn spawn(
        mut on_local_change: impl FnMut(String) -> bool + Send + 'static,
    ) -> anyhow::Result<Self> {
        let (apply_tx, apply_rx) = mpsc::channel::<String>();
        let (ready_tx, ready_rx) = mpsc::channel::<anyhow::Result<()>>();

        thread::Builder::new()
            .name("aether-clipboard".into())
            .spawn(move || {
                let mut clipboard = match arboard::Clipboard::new() {
                    Ok(cb) => {
                        let _ = ready_tx.send(Ok(()));
                        cb
                    }
                    Err(err) => {
                        let _ = ready_tx.send(Err(anyhow::anyhow!("clipboard unavailable: {err}")));
                        return;
                    }
                };

                let mut last_text = clipboard.get_text().ok();
                let mut last_seq = clipboard_sequence_number();

                loop {
                    match apply_rx.recv_timeout(POLL_INTERVAL) {
                        Ok(remote_text) => {
                            if last_text.as_deref() != Some(remote_text.as_str()) {
                                if let Err(err) = clipboard.set_text(remote_text.clone()) {
                                    tracing::debug!("failed to apply remote clipboard text: {err}");
                                }
                                last_text = Some(remote_text);
                            }
                            last_seq = clipboard_sequence_number();
                        }
                        Err(mpsc::RecvTimeoutError::Timeout) => {
                            // On Windows the sequence number tells us cheaply whether anything changed.
                            let seq = clipboard_sequence_number();
                            if seq.is_some() && seq == last_seq {
                                continue;
                            }
                            last_seq = seq;
                            let Ok(text) = clipboard.get_text() else {
                                continue;
                            };
                            if text.is_empty()
                                || text.len() > MAX_CLIPBOARD_TEXT_BYTES
                                || last_text.as_deref() == Some(text.as_str())
                            {
                                continue;
                            }
                            last_text = Some(text.clone());
                            if !on_local_change(text) {
                                break;
                            }
                        }
                        Err(mpsc::RecvTimeoutError::Disconnected) => break,
                    }
                }
            })?;

        ready_rx
            .recv()
            .unwrap_or_else(|_| Err(anyhow::anyhow!("clipboard thread exited during startup")))?;
        Ok(Self { apply_tx })
    }

    /// Writes text received from the peer into the local clipboard. Oversized text is ignored.
    pub fn apply_remote(&self, text: String) {
        if !text.is_empty() && text.len() <= MAX_CLIPBOARD_TEXT_BYTES {
            let _ = self.apply_tx.send(text);
        }
    }
}

fn clipboard_sequence_number() -> Option<u32> {
    #[cfg(target_os = "windows")]
    {
        Some(unsafe { windows::Win32::System::DataExchange::GetClipboardSequenceNumber() })
    }
    #[cfg(not(target_os = "windows"))]
    {
        None
    }
}
