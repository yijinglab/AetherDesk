//! Windows OLE `IDataObject` + `IStream` delayed-rendering clipboard engine (`Phase 2`).
//!
//! Enables zero-pretransfer, zero-staging-copy file pasting directly into Windows Explorer /
//! Desktop (`CFSTR_FILEDESCRIPTORW` + `CFSTR_FILECONTENTS` `TYMED_ISTREAM`, supporting up to
//! 8 GiB / 4096 entries with native Windows copy progress dialog & Cancel support) as well as
//! lazy image pasting (`PNG` / `CF_DIBV5` / `CF_DIB` fetched once on first `GetData`).
//!
//! Anti-snooping protection:
//! Every virtual `IDataObject` publishes Microsoft's three official exclusion formats:
//! - `CanIncludeInClipboardHistory = 0` (blocks Windows `Win+V` Clipboard History)
//! - `CanUploadToCloudClipboard = 0` (blocks `cbdhsvc` cloud sync)
//! - `ExcludeClipboardContentFromMonitorProcessing` (blocks third-party clipboard monitors)
//! Combined with focus-boundary registration, local in-host copy/paste triggers 0 network bytes.

#![allow(non_snake_case)]

use crate::{
    clipboard::{decode_png_to_rgba, encode_rgba_to_png, LazyClipboardProvider, LazyFileRangeReader},
    dib_codec::{build_cf_dib, build_cf_dibv5, parse_bmp_file_to_rgba},
};
use aether_proto::{
    LazyClipboardFileMeta, MAX_CLIPBOARD_FILE_RANGE_BYTES, MAX_CLIPBOARD_IMAGE_PNG_BYTES,
};
use std::{
    ffi::c_void,
    mem::{size_of, ManuallyDrop},
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    },
};
use windows::{
    core::{implement, Result as WinResult, HRESULT, PCWSTR, PWSTR},
    Win32::{
        Foundation::{
            GlobalFree, BOOL, DATA_S_SAMEFORMATETC, DV_E_FORMATETC, DV_E_LINDEX, DV_E_TYMED,
            E_FAIL, E_INVALIDARG, E_NOTIMPL, E_OUTOFMEMORY, FILETIME,
            OLE_E_ADVISENOTSUPPORTED, STG_E_INVALIDFUNCTION, S_FALSE, S_OK,
        },
        Storage::FileSystem::{FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL},
        System::{
            Com::{
                CoTaskMemAlloc, IAdviseSink, IDataObject, IDataObject_Impl, IEnumFORMATETC,
                IEnumFORMATETC_Impl, IEnumSTATDATA, ISequentialStream_Impl, IStream, IStream_Impl,
                DATADIR_GET, DVASPECT_CONTENT, FORMATETC, LOCKTYPE, STATFLAG, STATFLAG_NONAME,
                STATSTG, STGC, STGMEDIUM, STGMEDIUM_0, STGM_READ, STGTY_STREAM, STREAM_SEEK,
                STREAM_SEEK_CUR, STREAM_SEEK_END, STREAM_SEEK_SET, TYMED_HGLOBAL, TYMED_ISTREAM,
            },
            DataExchange::RegisterClipboardFormatW,
            Memory::{GlobalAlloc, GlobalLock, GlobalUnlock, GMEM_MOVEABLE, GMEM_ZEROINIT},
            Ole::{
                OleInitialize, OleSetClipboard, OleUninitialize, CF_DIB, CF_DIBV5,
                DROPEFFECT_COPY,
            },
        },
        UI::Shell::{
            FD_ATTRIBUTES, FD_FILESIZE, FD_PROGRESSUI, FD_UNICODE, FD_WRITESTIME, FILEDESCRIPTORW,
            FILEGROUPDESCRIPTORW,
        },
    },
};

const READAHEAD_CHUNK_BYTES: usize = 256 * 1024;
const WINDOWS_EPOCH_DIFF_SECS: u64 = 11_644_473_600;

fn register_format_u16(name: &str) -> u16 {
    let wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
    let id = unsafe { RegisterClipboardFormatW(PCWSTR(wide.as_ptr())) };
    id as u16
}

fn unix_to_filetime(unix_secs: u64) -> FILETIME {
    if unix_secs == 0 {
        return FILETIME::default();
    }
    let ticks = unix_secs
        .saturating_add(WINDOWS_EPOCH_DIFF_SECS)
        .saturating_mul(10_000_000);
    FILETIME {
        dwLowDateTime: ticks as u32,
        dwHighDateTime: (ticks >> 32) as u32,
    }
}

unsafe fn alloc_hglobal_medium(bytes: &[u8]) -> WinResult<STGMEDIUM> {
    let hglobal = GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, bytes.len().max(1))?;
    let dst = GlobalLock(hglobal) as *mut u8;
    if dst.is_null() {
        let _ = GlobalFree(hglobal);
        return Err(E_OUTOFMEMORY.into());
    }
    if !bytes.is_empty() {
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), dst, bytes.len());
    }
    let _ = GlobalUnlock(hglobal);
    Ok(STGMEDIUM {
        tymed: TYMED_HGLOBAL.0 as u32,
        u: STGMEDIUM_0 { hGlobal: hglobal },
        pUnkForRelease: ManuallyDrop::new(None),
    })
}

/// Builds the raw Win32 `FILEGROUPDESCRIPTORW` HGLOBAL payload for `entries`.
pub(crate) fn build_file_group_descriptor_w_bytes(entries: &[LazyClipboardFileMeta]) -> Vec<u8> {
    let count = entries.len();
    let header_size = size_of::<u32>();
    let desc_size = size_of::<FILEDESCRIPTORW>();
    let total_size = header_size + count.max(1) * desc_size;
    let mut out = vec![0u8; total_size];
    out[0..4].copy_from_slice(&(count as u32).to_le_bytes());

    let flags = (FD_UNICODE.0
        | FD_ATTRIBUTES.0
        | FD_FILESIZE.0
        | FD_WRITESTIME.0
        | FD_PROGRESSUI.0) as u32;

    for (idx, entry) in entries.iter().enumerate() {
        let mut fd = FILEDESCRIPTORW::default();
        fd.dwFlags = flags;
        fd.dwFileAttributes = if entry.is_dir {
            FILE_ATTRIBUTE_DIRECTORY.0
        } else {
            FILE_ATTRIBUTE_NORMAL.0
        };
        fd.ftLastWriteTime = unix_to_filetime(entry.modified_unix);
        if !entry.is_dir {
            fd.nFileSizeHigh = (entry.file_size >> 32) as u32;
            fd.nFileSizeLow = entry.file_size as u32;
        }
        let mut c_file_name = [0u16; 260];
        let win_rel = entry.rel_path.replace('/', "\\");
        let mut wpos = 0usize;
        for u in win_rel.encode_utf16() {
            if wpos + 1 >= c_file_name.len() {
                break;
            }
            c_file_name[wpos] = u;
            wpos += 1;
        }
        c_file_name[wpos] = 0;
        fd.cFileName = c_file_name;

        let off = header_size + idx * desc_size;
        let src = unsafe {
            std::slice::from_raw_parts((&fd as *const FILEDESCRIPTORW).cast::<u8>(), desc_size)
        };
        out[off..off + desc_size].copy_from_slice(src);
    }

    // Sanity check alignment with `FILEGROUPDESCRIPTORW` header offset (`offset_of!(fgd) == 4`).
    debug_assert_eq!(
        size_of::<FILEGROUPDESCRIPTORW>(),
        size_of::<u32>() + size_of::<FILEDESCRIPTORW>()
    );
    out
}

#[derive(Clone, Copy)]
struct OleClipFormats {
    aether_remote: u16,
    preferred_dropeffect: u16,
    can_include_history: u16,
    can_upload_cloud: u16,
    exclude_monitor: u16,
    file_group_desc_w: u16,
    file_contents: u16,
    png: u16,
    image_png: u16,
    dibv5: u16,
    dib: u16,
}

impl OleClipFormats {
    fn init() -> Self {
        Self {
            aether_remote: register_format_u16("AetherDeskRemoteClipboard"),
            preferred_dropeffect: register_format_u16("Preferred DropEffect"),
            can_include_history: register_format_u16("CanIncludeInClipboardHistory"),
            can_upload_cloud: register_format_u16("CanUploadToCloudClipboard"),
            exclude_monitor: register_format_u16("ExcludeClipboardContentFromMonitorProcessing"),
            file_group_desc_w: register_format_u16("FileGroupDescriptorW"),
            file_contents: register_format_u16("FileContents"),
            png: register_format_u16("PNG"),
            image_png: register_format_u16("image/png"),
            dibv5: CF_DIBV5.0,
            dib: CF_DIB.0,
        }
    }
}

fn make_formatetc(cf: u16, tymed: u32, lindex: i32) -> FORMATETC {
    FORMATETC {
        cfFormat: cf,
        ptd: std::ptr::null_mut(),
        dwAspect: DVASPECT_CONTENT.0,
        lindex,
        tymed,
    }
}

#[implement(IEnumFORMATETC)]
struct FormatEtcEnum {
    formats: Vec<FORMATETC>,
    index: AtomicUsize,
}

impl IEnumFORMATETC_Impl for FormatEtcEnum_Impl {
    fn Next(&self, celt: u32, rgelt: *mut FORMATETC, pceltfetched: *mut u32) -> HRESULT {
        if rgelt.is_null() {
            return E_INVALIDARG;
        }
        if celt > 1 && pceltfetched.is_null() {
            return E_INVALIDARG;
        }
        let mut fetched = 0u32;
        while fetched < celt {
            let cur = self.index.load(Ordering::Relaxed);
            if cur >= self.formats.len() {
                break;
            }
            if self
                .index
                .compare_exchange(cur, cur + 1, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
            {
                unsafe {
                    *rgelt.add(fetched as usize) = self.formats[cur];
                }
                fetched += 1;
            }
        }
        if !pceltfetched.is_null() {
            unsafe {
                *pceltfetched = fetched;
            }
        }
        if fetched == celt {
            S_OK
        } else {
            S_FALSE
        }
    }

    fn Skip(&self, celt: u32) -> WinResult<()> {
        let cur = self.index.load(Ordering::Relaxed);
        let next = cur.saturating_add(celt as usize);
        if next > self.formats.len() {
            self.index.store(self.formats.len(), Ordering::Release);
            Err(S_FALSE.into())
        } else {
            self.index.store(next, Ordering::Release);
            Ok(())
        }
    }

    fn Reset(&self) -> WinResult<()> {
        self.index.store(0, Ordering::Release);
        Ok(())
    }

    fn Clone(&self) -> WinResult<IEnumFORMATETC> {
        let cloned = FormatEtcEnum {
            formats: self.formats.clone(),
            index: AtomicUsize::new(self.index.load(Ordering::Acquire)),
        };
        Ok(cloned.into())
    }
}

struct RemoteFileStreamState {
    pos: u64,
    reader: Option<Box<dyn LazyFileRangeReader>>,
    buf: Vec<u8>,
    buf_offset: u64,
}

/// On-demand `IStream` backing `CFSTR_FILECONTENTS` for one remote file.
/// Opens the remote QUIC range stream lazily on the first `Read` call, prefetches in 256 KiB
/// chunks for Explorer speed, and cancels immediately when dropped (Explorer Cancel button).
#[implement(IStream)]
struct RemoteFileStream {
    file_name: String,
    file_size: u64,
    modified_unix: u64,
    offer_id: u64,
    entry_index: u32,
    provider: Arc<dyn LazyClipboardProvider>,
    state: Mutex<RemoteFileStreamState>,
}

impl RemoteFileStream {
    fn new(
        entry: &LazyClipboardFileMeta,
        offer_id: u64,
        entry_index: u32,
        provider: Arc<dyn LazyClipboardProvider>,
    ) -> Self {
        Self {
            file_name: entry.rel_path.replace('/', "\\"),
            file_size: entry.file_size,
            modified_unix: entry.modified_unix,
            offer_id,
            entry_index,
            provider,
            state: Mutex::new(RemoteFileStreamState {
                pos: 0,
                reader: None,
                buf: Vec::new(),
                buf_offset: 0,
            }),
        }
    }
}

impl ISequentialStream_Impl for RemoteFileStream_Impl {
    fn Read(&self, pv: *mut c_void, cb: u32, pcbread: *mut u32) -> HRESULT {
        if pv.is_null() {
            return E_INVALIDARG;
        }
        let mut guard = match self.state.lock() {
            Ok(g) => g,
            Err(_) => return E_FAIL,
        };
        if cb == 0 || guard.pos >= self.file_size {
            if !pcbread.is_null() {
                unsafe {
                    *pcbread = 0;
                }
            }
            return S_FALSE;
        }

        let want = (cb as usize).min((self.file_size - guard.pos) as usize);
        let dst = unsafe { std::slice::from_raw_parts_mut(pv.cast::<u8>(), want) };
        let mut written = 0usize;

        while written < want {
            let cur_pos = guard.pos;
            let buf_end = guard.buf_offset.saturating_add(guard.buf.len() as u64);
            if cur_pos >= guard.buf_offset && cur_pos < buf_end {
                let start = (cur_pos - guard.buf_offset) as usize;
                let avail = guard.buf.len() - start;
                let take = avail.min(want - written);
                dst[written..written + take].copy_from_slice(&guard.buf[start..start + take]);
                written += take;
                guard.pos = guard.pos.saturating_add(take as u64);
                continue;
            }

            // Need to fetch the next chunk from the remote peer.
            if guard.reader.is_none() {
                match self.provider.open_file_range_reader(
                    self.offer_id,
                    self.entry_index,
                    self.file_size,
                ) {
                    Ok(r) => guard.reader = Some(r),
                    Err(err) => {
                        tracing::warn!(
                            "OLE IStream open_file_range_reader(offer={}, idx={}) failed: {err:#}",
                            self.offer_id,
                            self.entry_index
                        );
                        if !pcbread.is_null() {
                            unsafe {
                                *pcbread = written as u32;
                            }
                        }
                        return if written > 0 { S_FALSE } else { E_FAIL };
                    }
                }
            }

            let remaining_file = self.file_size.saturating_sub(cur_pos);
            let fetch_len = remaining_file
                .min((want - written).max(READAHEAD_CHUNK_BYTES) as u64)
                .min(u64::from(MAX_CLIPBOARD_FILE_RANGE_BYTES)) as u32;
            let fetch_res = guard
                .reader
                .as_mut()
                .expect("reader initialized above")
                .read_range(cur_pos, fetch_len);
            match fetch_res {
                Ok(chunk) if chunk.is_empty() => break,
                Ok(chunk) => {
                    guard.buf_offset = cur_pos;
                    guard.buf = chunk;
                }
                Err(err) => {
                    tracing::warn!(
                        "OLE IStream read_range(offer={}, idx={}, off={cur_pos}) failed: {err:#}",
                        self.offer_id,
                        self.entry_index
                    );
                    guard.reader = None;
                    if !pcbread.is_null() {
                        unsafe {
                            *pcbread = written as u32;
                        }
                    }
                    return if written > 0 { S_FALSE } else { E_FAIL };
                }
            }
        }

        if guard.pos >= self.file_size {
            // Release remote BiStream promptly once EOF is reached.
            guard.reader = None;
        }
        if !pcbread.is_null() {
            unsafe {
                *pcbread = written as u32;
            }
        }
        if written < cb as usize {
            S_FALSE
        } else {
            S_OK
        }
    }

    fn Write(&self, _pv: *const c_void, _cb: u32, _pcbwritten: *mut u32) -> HRESULT {
        STG_E_INVALIDFUNCTION
    }
}

impl IStream_Impl for RemoteFileStream_Impl {
    fn Seek(&self, dlibmove: i64, dworigin: STREAM_SEEK, plibnewposition: *mut u64) -> WinResult<()> {
        let mut guard = self.state.lock().map_err(|_| windows::core::Error::from(E_FAIL))?;
        let base: i128 = match dworigin {
            STREAM_SEEK_SET => 0,
            STREAM_SEEK_CUR => i128::from(guard.pos),
            STREAM_SEEK_END => i128::from(self.file_size),
            _ => return Err(STG_E_INVALIDFUNCTION.into()),
        };
        let target = base + i128::from(dlibmove);
        if target < 0 || target > i128::from(self.file_size) {
            return Err(STG_E_INVALIDFUNCTION.into());
        }
        guard.pos = target as u64;
        if !plibnewposition.is_null() {
            unsafe {
                *plibnewposition = guard.pos;
            }
        }
        Ok(())
    }

    fn SetSize(&self, _libnewsize: u64) -> WinResult<()> {
        Err(STG_E_INVALIDFUNCTION.into())
    }

    fn CopyTo(
        &self,
        _pstm: Option<&IStream>,
        _cb: u64,
        _pcbread: *mut u64,
        _pcbwritten: *mut u64,
    ) -> WinResult<()> {
        Err(E_NOTIMPL.into())
    }

    fn Commit(&self, _grfcommitflags: &STGC) -> WinResult<()> {
        Ok(())
    }

    fn Revert(&self) -> WinResult<()> {
        Err(E_NOTIMPL.into())
    }

    fn LockRegion(&self, _liboffset: u64, _cb: u64, _dwlocktype: &LOCKTYPE) -> WinResult<()> {
        Err(STG_E_INVALIDFUNCTION.into())
    }

    fn UnlockRegion(&self, _liboffset: u64, _cb: u64, _dwlocktype: u32) -> WinResult<()> {
        Err(STG_E_INVALIDFUNCTION.into())
    }

    fn Stat(&self, pstatstg: *mut STATSTG, grfstatflag: &STATFLAG) -> WinResult<()> {
        if pstatstg.is_null() {
            return Err(E_INVALIDARG.into());
        }
        let mut st = STATSTG::default();
        st.r#type = STGTY_STREAM.0 as u32;
        st.cbSize = self.file_size;
        st.mtime = unix_to_filetime(self.modified_unix);
        st.grfMode = STGM_READ;
        if grfstatflag.0 != STATFLAG_NONAME.0 {
            let wide: Vec<u16> = self.file_name.encode_utf16().chain(std::iter::once(0)).collect();
            let byte_len = wide.len() * 2;
            unsafe {
                let raw = CoTaskMemAlloc(byte_len);
                if !raw.is_null() {
                    std::ptr::copy_nonoverlapping(wide.as_ptr(), raw.cast::<u16>(), wide.len());
                    st.pwcsName = PWSTR(raw.cast::<u16>());
                }
            }
        }
        unsafe {
            *pstatstg = st;
        }
        Ok(())
    }

    fn Clone(&self) -> WinResult<IStream> {
        let entry = LazyClipboardFileMeta {
            rel_path: self.file_name.clone(),
            is_dir: false,
            file_size: self.file_size,
            modified_unix: self.modified_unix,
        };
        let cloned = RemoteFileStream::new(
            &entry,
            self.offer_id,
            self.entry_index,
            Arc::clone(&self.provider),
        );
        if let Ok(cur) = self.state.lock() {
            if let Ok(mut dst) = cloned.state.lock() {
                dst.pos = cur.pos;
            }
        }
        Ok(cloned.into())
    }
}

struct CachedImagePayloads {
    png: Vec<u8>,
    dibv5: Vec<u8>,
    dib40: Vec<u8>,
}

enum VirtualPayloadKind {
    Image {
        offer_id: u64,
        cached: Mutex<Option<Arc<CachedImagePayloads>>>,
    },
    Files {
        offer_id: u64,
        entries: Vec<LazyClipboardFileMeta>,
        fgd_bytes: Vec<u8>,
        /// When the batch is a single `.png`/`.bmp` file (`<= 32 MiB`), also expose lazy bitmap
        /// formats so `Ctrl+V` into WeChat/Paint/Word pastes the image while Explorer streams the file!
        single_image_ext: Option<String>,
        cached_companion_img: Mutex<Option<Arc<CachedImagePayloads>>>,
    },
}

fn single_companion_image_ext(entries: &[LazyClipboardFileMeta]) -> Option<String> {
    if entries.len() != 1 {
        return None;
    }
    let e = &entries[0];
    if e.is_dir || e.file_size == 0 || e.file_size > MAX_CLIPBOARD_IMAGE_PNG_BYTES as u64 {
        return None;
    }
    let ext = std::path::Path::new(&e.rel_path)
        .extension()
        .and_then(|s| s.to_str())?
        .to_ascii_lowercase();
    matches!(ext.as_str(), "png" | "bmp").then_some(ext)
}

#[implement(IDataObject)]
struct VirtualClipboardDataObject {
    bridge_id: u64,
    fmts: OleClipFormats,
    provider: Arc<dyn LazyClipboardProvider>,
    kind: VirtualPayloadKind,
}

impl VirtualClipboardDataObject {
    fn new_lazy_image(
        bridge_id: u64,
        offer_id: u64,
        provider: Arc<dyn LazyClipboardProvider>,
    ) -> Self {
        Self {
            bridge_id,
            fmts: OleClipFormats::init(),
            provider,
            kind: VirtualPayloadKind::Image {
                offer_id,
                cached: Mutex::new(None),
            },
        }
    }

    fn new_lazy_files(
        bridge_id: u64,
        offer_id: u64,
        entries: Vec<LazyClipboardFileMeta>,
        provider: Arc<dyn LazyClipboardProvider>,
    ) -> Self {
        let fgd_bytes = build_file_group_descriptor_w_bytes(&entries);
        let single_image_ext = single_companion_image_ext(&entries);
        Self {
            bridge_id,
            fmts: OleClipFormats::init(),
            provider,
            kind: VirtualPayloadKind::Files {
                offer_id,
                entries,
                fgd_bytes,
                single_image_ext,
                cached_companion_img: Mutex::new(None),
            },
        }
    }

    fn advertised_formats(&self) -> Vec<FORMATETC> {
        let hglobal = TYMED_HGLOBAL.0 as u32;
        let istream = TYMED_ISTREAM.0 as u32;
        let mut list = Vec::with_capacity(12);
        if self.fmts.aether_remote != 0 {
            list.push(make_formatetc(self.fmts.aether_remote, hglobal, -1));
        }
        if self.fmts.can_include_history != 0 {
            list.push(make_formatetc(self.fmts.can_include_history, hglobal, -1));
        }
        if self.fmts.can_upload_cloud != 0 {
            list.push(make_formatetc(self.fmts.can_upload_cloud, hglobal, -1));
        }
        if self.fmts.exclude_monitor != 0 {
            list.push(make_formatetc(self.fmts.exclude_monitor, hglobal, -1));
        }
        match &self.kind {
            VirtualPayloadKind::Image { .. } => {
                if self.fmts.png != 0 {
                    list.push(make_formatetc(self.fmts.png, hglobal, -1));
                }
                if self.fmts.image_png != 0 {
                    list.push(make_formatetc(self.fmts.image_png, hglobal, -1));
                }
                list.push(make_formatetc(self.fmts.dibv5, hglobal, -1));
                list.push(make_formatetc(self.fmts.dib, hglobal, -1));
            }
            VirtualPayloadKind::Files {
                single_image_ext, ..
            } => {
                if self.fmts.file_group_desc_w != 0 {
                    list.push(make_formatetc(self.fmts.file_group_desc_w, hglobal, -1));
                }
                if self.fmts.file_contents != 0 {
                    list.push(make_formatetc(self.fmts.file_contents, istream, -1));
                }
                if self.fmts.preferred_dropeffect != 0 {
                    list.push(make_formatetc(self.fmts.preferred_dropeffect, hglobal, -1));
                }
                if single_image_ext.is_some() {
                    if self.fmts.png != 0 {
                        list.push(make_formatetc(self.fmts.png, hglobal, -1));
                    }
                    list.push(make_formatetc(self.fmts.dibv5, hglobal, -1));
                    list.push(make_formatetc(self.fmts.dib, hglobal, -1));
                }
            }
        }
        list
    }

    fn resolve_image_payloads(&self) -> WinResult<Arc<CachedImagePayloads>> {
        match &self.kind {
            VirtualPayloadKind::Image { offer_id, cached } => {
                if let Ok(g) = cached.lock() {
                    if let Some(ref hit) = *g {
                        return Ok(Arc::clone(hit));
                    }
                }
                let (w, h, png) = self
                    .provider
                    .pull_image(*offer_id)
                    .map_err(|_| windows::core::Error::from(E_FAIL))?;
                let (dw, dh, rgba) = decode_png_to_rgba(&png)
                    .map_err(|_| windows::core::Error::from(E_FAIL))?;
                let (rw, rh) = if dw > 0 && dh > 0 { (dw, dh) } else { (w, h) };
                let dibv5 = build_cf_dibv5(rw, rh, &rgba)
                    .map_err(|_| windows::core::Error::from(E_FAIL))?;
                let dib40 = build_cf_dib(rw, rh, &rgba)
                    .map_err(|_| windows::core::Error::from(E_FAIL))?;
                let built = Arc::new(CachedImagePayloads { png, dibv5, dib40 });
                if let Ok(mut g) = cached.lock() {
                    *g = Some(Arc::clone(&built));
                }
                Ok(built)
            }
            VirtualPayloadKind::Files {
                offer_id,
                entries,
                single_image_ext,
                cached_companion_img,
                ..
            } => {
                let Some(ext) = single_image_ext.as_deref() else {
                    return Err(DV_E_FORMATETC.into());
                };
                if let Ok(g) = cached_companion_img.lock() {
                    if let Some(ref hit) = *g {
                        return Ok(Arc::clone(hit));
                    }
                }
                let file_size = entries.first().map(|e| e.file_size).unwrap_or(0);
                if file_size == 0 || file_size > MAX_CLIPBOARD_IMAGE_PNG_BYTES as u64 {
                    return Err(DV_E_FORMATETC.into());
                }
                let mut reader = self
                    .provider
                    .open_file_range_reader(*offer_id, 0, file_size)
                    .map_err(|_| windows::core::Error::from(E_FAIL))?;
                let mut raw = Vec::with_capacity(file_size as usize);
                while (raw.len() as u64) < file_size {
                    let want = (file_size - raw.len() as u64)
                        .min(u64::from(MAX_CLIPBOARD_FILE_RANGE_BYTES)) as u32;
                    let chunk = reader
                        .read_range(raw.len() as u64, want)
                        .map_err(|_| windows::core::Error::from(E_FAIL))?;
                    if chunk.is_empty() {
                        break;
                    }
                    raw.extend_from_slice(&chunk);
                }
                let (w, h, rgba, png) = if ext == "png" {
                    let (w, h, rgba) = decode_png_to_rgba(&raw)
                        .map_err(|_| windows::core::Error::from(E_FAIL))?;
                    (w, h, rgba, raw)
                } else {
                    let (w, h, rgba) = parse_bmp_file_to_rgba(&raw)
                        .map_err(|_| windows::core::Error::from(E_FAIL))?;
                    let png = encode_rgba_to_png(w, h, &rgba)
                        .map_err(|_| windows::core::Error::from(E_FAIL))?;
                    (w, h, rgba, png)
                };
                let dibv5 =
                    build_cf_dibv5(w, h, &rgba).map_err(|_| windows::core::Error::from(E_FAIL))?;
                let dib40 =
                    build_cf_dib(w, h, &rgba).map_err(|_| windows::core::Error::from(E_FAIL))?;
                let built = Arc::new(CachedImagePayloads { png, dibv5, dib40 });
                if let Ok(mut g) = cached_companion_img.lock() {
                    *g = Some(Arc::clone(&built));
                }
                Ok(built)
            }
        }
    }

    fn match_format(&self, fmt: &FORMATETC) -> Result<(), HRESULT> {
        if fmt.dwAspect != DVASPECT_CONTENT.0 {
            return Err(DV_E_FORMATETC);
        }
        let cf = fmt.cfFormat;
        let want_hglobal = (fmt.tymed & (TYMED_HGLOBAL.0 as u32)) != 0;
        let want_istream = (fmt.tymed & (TYMED_ISTREAM.0 as u32)) != 0;

        if cf != 0
            && (cf == self.fmts.aether_remote
                || cf == self.fmts.can_include_history
                || cf == self.fmts.can_upload_cloud
                || cf == self.fmts.exclude_monitor)
        {
            return if want_hglobal { Ok(()) } else { Err(DV_E_TYMED) };
        }

        match &self.kind {
            VirtualPayloadKind::Image { .. } => {
                if (cf != 0 && (cf == self.fmts.png || cf == self.fmts.image_png))
                    || cf == self.fmts.dibv5
                    || cf == self.fmts.dib
                {
                    return if want_hglobal { Ok(()) } else { Err(DV_E_TYMED) };
                }
            }
            VirtualPayloadKind::Files {
                entries,
                single_image_ext,
                ..
            } => {
                if cf != 0 && cf == self.fmts.file_group_desc_w {
                    return if want_hglobal { Ok(()) } else { Err(DV_E_TYMED) };
                }
                if cf != 0 && cf == self.fmts.preferred_dropeffect {
                    return if want_hglobal { Ok(()) } else { Err(DV_E_TYMED) };
                }
                if cf != 0 && cf == self.fmts.file_contents {
                    if !want_istream {
                        return Err(DV_E_TYMED);
                    }
                    if fmt.lindex < -1 || (fmt.lindex >= 0 && (fmt.lindex as usize) >= entries.len())
                    {
                        return Err(DV_E_LINDEX);
                    }
                    return Ok(());
                }
                if single_image_ext.is_some()
                    && ((cf != 0 && cf == self.fmts.png)
                        || cf == self.fmts.dibv5
                        || cf == self.fmts.dib)
                {
                    return if want_hglobal { Ok(()) } else { Err(DV_E_TYMED) };
                }
            }
        }
        Err(DV_E_FORMATETC)
    }
}

impl IDataObject_Impl for VirtualClipboardDataObject_Impl {
    fn GetData(&self, pformatetcin: *const FORMATETC) -> WinResult<STGMEDIUM> {
        if pformatetcin.is_null() {
            return Err(E_INVALIDARG.into());
        }
        let fmt = unsafe { *pformatetcin };
        if let Err(hr) = self.match_format(&fmt) {
            return Err(hr.into());
        }
        let cf = fmt.cfFormat;

        unsafe {
            if cf != 0 && cf == self.fmts.aether_remote {
                return alloc_hglobal_medium(&self.bridge_id.to_le_bytes());
            }
            if cf != 0 && (cf == self.fmts.can_include_history || cf == self.fmts.can_upload_cloud)
            {
                return alloc_hglobal_medium(&0u32.to_le_bytes());
            }
            if cf != 0 && cf == self.fmts.exclude_monitor {
                return alloc_hglobal_medium(&0u32.to_le_bytes());
            }
            if cf != 0 && cf == self.fmts.preferred_dropeffect {
                return alloc_hglobal_medium(&(DROPEFFECT_COPY.0).to_le_bytes());
            }

            if let VirtualPayloadKind::Files {
                offer_id,
                entries,
                fgd_bytes,
                ..
            } = &self.kind
            {
                if cf != 0 && cf == self.fmts.file_group_desc_w {
                    return alloc_hglobal_medium(fgd_bytes);
                }
                if cf != 0 && cf == self.fmts.file_contents {
                    let idx = if fmt.lindex < 0 { 0usize } else { fmt.lindex as usize };
                    let Some(entry) = entries.get(idx) else {
                        return Err(DV_E_LINDEX.into());
                    };
                    let stream: IStream = RemoteFileStream::new(
                        entry,
                        *offer_id,
                        idx as u32,
                        Arc::clone(&self.provider),
                    )
                    .into();
                    return Ok(STGMEDIUM {
                        tymed: TYMED_ISTREAM.0 as u32,
                        u: STGMEDIUM_0 {
                            pstm: ManuallyDrop::new(Some(stream)),
                        },
                        pUnkForRelease: ManuallyDrop::new(None),
                    });
                }
            }

            if (cf != 0 && (cf == self.fmts.png || cf == self.fmts.image_png))
                || cf == self.fmts.dibv5
                || cf == self.fmts.dib
            {
                let imgs = self.resolve_image_payloads()?;
                if cf == self.fmts.dibv5 {
                    return alloc_hglobal_medium(&imgs.dibv5);
                }
                if cf == self.fmts.dib {
                    return alloc_hglobal_medium(&imgs.dib40);
                }
                return alloc_hglobal_medium(&imgs.png);
            }
        }
        Err(DV_E_FORMATETC.into())
    }

    fn GetDataHere(&self, _pformatetc: *const FORMATETC, _pmedium: *mut STGMEDIUM) -> WinResult<()> {
        Err(E_NOTIMPL.into())
    }

    fn QueryGetData(&self, pformatetc: *const FORMATETC) -> HRESULT {
        if pformatetc.is_null() {
            return E_INVALIDARG;
        }
        let fmt = unsafe { *pformatetc };
        match self.match_format(&fmt) {
            Ok(()) => S_OK,
            Err(hr) => hr,
        }
    }

    fn GetCanonicalFormatEtc(
        &self,
        _pformatectin: *const FORMATETC,
        pformatetcout: *mut FORMATETC,
    ) -> HRESULT {
        if !pformatetcout.is_null() {
            unsafe {
                (*pformatetcout).ptd = std::ptr::null_mut();
            }
        }
        DATA_S_SAMEFORMATETC
    }

    fn SetData(
        &self,
        _pformatetc: *const FORMATETC,
        _pmedium: *const STGMEDIUM,
        _frelease: BOOL,
    ) -> WinResult<()> {
        Err(E_NOTIMPL.into())
    }

    fn EnumFormatEtc(&self, dwdirection: u32) -> WinResult<IEnumFORMATETC> {
        if dwdirection != DATADIR_GET.0 as u32 {
            return Err(E_NOTIMPL.into());
        }
        let en = FormatEtcEnum {
            formats: self.advertised_formats(),
            index: AtomicUsize::new(0),
        };
        Ok(en.into())
    }

    fn DAdvise(
        &self,
        _pformatetc: *const FORMATETC,
        _advf: u32,
        _padvsink: Option<&IAdviseSink>,
    ) -> WinResult<u32> {
        Err(OLE_E_ADVISENOTSUPPORTED.into())
    }

    fn DUnadvise(&self, _dwconnection: u32) -> WinResult<()> {
        Err(OLE_E_ADVISENOTSUPPORTED.into())
    }

    fn EnumDAdvise(&self) -> WinResult<IEnumSTATDATA> {
        Err(OLE_E_ADVISENOTSUPPORTED.into())
    }
}

#[link(name = "ole32")]
extern "system" {
    #[link_name = "OleIsCurrentClipboard"]
    fn raw_ole_is_current_clipboard(p_data_obj: *mut c_void) -> i32;
}

/// STA-thread OLE clipboard lifecycle helper owned by `WinClipboardEngine`.
pub(crate) struct WinOleClipboardHost {
    ole_initialized: bool,
    active_obj: Option<IDataObject>,
}

impl WinOleClipboardHost {
    pub fn init_sta() -> Self {
        let ok = unsafe { OleInitialize(None).is_ok() };
        if !ok {
            tracing::warn!("OleInitialize(STA) failed; OLE delayed clipboard rendering disabled");
        }
        Self {
            ole_initialized: ok,
            active_obj: None,
        }
    }

    pub fn is_active(&self) -> bool {
        self.active_obj.is_some()
    }

    pub fn is_current_clipboard_owner(&mut self) -> bool {
        let Some(ref obj) = self.active_obj else {
            return false;
        };
        // `OleIsCurrentClipboard` returns `S_OK (0)` ONLY when our `IDataObject` is still the
        // active clipboard owner, and `S_FALSE (1)` once replaced by another app. (Note:
        // `windows::Win32::System::Ole::OleIsCurrentClipboard` calls `.ok()` which treats `S_FALSE`
        // as `Ok(())`, so we MUST check `== 0` directly!)
        let hr = unsafe { raw_ole_is_current_clipboard(windows::core::Interface::as_raw(obj)) };
        let owned = hr == S_OK.0;
        if !owned {
            self.active_obj = None;
        }
        owned
    }

    pub fn clear_if_owned(&mut self) {
        if self.is_current_clipboard_owner() {
            unsafe {
                let _ = OleSetClipboard(None::<&IDataObject>);
            }
        }
        self.active_obj = None;
    }

    pub fn set_lazy_image(
        &mut self,
        bridge_id: u64,
        offer_id: u64,
        provider: Arc<dyn LazyClipboardProvider>,
    ) -> anyhow::Result<()> {
        if !self.ole_initialized {
            anyhow::bail!("OLE STA not initialized");
        }
        let obj: IDataObject =
            VirtualClipboardDataObject::new_lazy_image(bridge_id, offer_id, provider).into();
        unsafe {
            OleSetClipboard(&obj).map_err(|e| anyhow::anyhow!("OleSetClipboard(image) failed: {e}"))?;
        }
        self.active_obj = Some(obj);
        Ok(())
    }

    pub fn set_lazy_files(
        &mut self,
        bridge_id: u64,
        offer_id: u64,
        entries: Vec<LazyClipboardFileMeta>,
        provider: Arc<dyn LazyClipboardProvider>,
    ) -> anyhow::Result<()> {
        if !self.ole_initialized {
            anyhow::bail!("OLE STA not initialized");
        }
        if entries.is_empty() {
            return Ok(());
        }
        let obj: IDataObject =
            VirtualClipboardDataObject::new_lazy_files(bridge_id, offer_id, entries, provider)
                .into();
        unsafe {
            OleSetClipboard(&obj).map_err(|e| anyhow::anyhow!("OleSetClipboard(files) failed: {e}"))?;
        }
        self.active_obj = Some(obj);
        Ok(())
    }
}

impl Drop for WinOleClipboardHost {
    fn drop(&mut self) {
        self.clear_if_owned();
        if self.ole_initialized {
            unsafe {
                OleUninitialize();
            }
            self.ole_initialized = false;
        }
    }
}
