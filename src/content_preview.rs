use super::{EntryReader, ForensicFileEntry, MainWindow, VirtualBlockDevice};
use image::{DynamicImage, ImageDecoder, ImageFormat, ImageReader};
use sea_tool::case_sqlite::read_entry_window;
use sea_tool::strings_ioc::{decode_bytes_with_encoding, TextEncoding};
use slint::{ComponentHandle, Image, Rgba8Pixel, SharedPixelBuffer};
use std::io::Cursor;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{mpsc, OnceLock};

const TEXT_BYTES: usize = 32 * 1024;
const IMAGE_BYTES: u64 = 32 * 1024 * 1024;
const MAX_DECODED_BYTES: u64 = 96 * 1024 * 1024;
static GENERATION: AtomicU64 = AtomicU64::new(0);

struct Request {
    generation: u64,
    window: slint::Weak<MainWindow>,
    entry: ForensicFileEntry,
    reader: Option<EntryReader>,
    encoding: TextEncoding,
}

enum Content {
    Picture(image::RgbaImage),
    Text(String, &'static str),
}

pub(super) fn update(
    window: &MainWindow,
    entry: Option<&ForensicFileEntry>,
    reader: Option<EntryReader>,
    encoding: TextEncoding,
) {
    let generation = GENERATION.fetch_add(1, Ordering::Relaxed) + 1;
    window.set_content_image(Image::default());
    window.set_content_text("".into());
    window.set_content_note("".into());
    let Some(entry) = entry else { return };
    window.set_content_note("正在读取文件内容…".into());

    // Decode one file at a time; skip superseded selections before reading evidence.
    static WORKER: OnceLock<mpsc::Sender<Request>> = OnceLock::new();
    let sender = WORKER.get_or_init(|| {
        let (sender, receiver) = mpsc::channel::<Request>();
        std::thread::spawn(move || {
            while let Ok(request) = receiver.recv() {
                let current = || GENERATION.load(Ordering::Relaxed) == request.generation;
                if !current() {
                    continue;
                }
                let content = read_content(
                    &request.entry,
                    request.reader.as_ref(),
                    request.encoding,
                );
                if !current() {
                    continue;
                }
                let generation = request.generation;
                let _ = request.window.upgrade_in_event_loop(move |ui| {
                    if GENERATION.load(Ordering::Relaxed) != generation {
                        return;
                    }
                    match content {
                        Ok(Content::Picture(pixels)) => {
                            let buffer = SharedPixelBuffer::<Rgba8Pixel>::clone_from_slice(
                                pixels.as_raw(),
                                pixels.width(),
                                pixels.height(),
                            );
                            ui.set_content_image(Image::from_rgba8(buffer));
                            ui.set_content_note("".into());
                        }
                        Ok(Content::Text(body, caption)) => {
                            ui.set_content_text(body.into());
                            ui.set_content_note(caption.into());
                        }
                        Err(reason) => ui.set_content_note(reason.into()),
                    }
                });
            }
        });
        sender
    });
    if sender
        .send(Request {
            generation,
            window: window.as_weak(),
            entry: entry.clone(),
            reader,
            encoding,
        })
        .is_err()
    {
        window.set_content_note("无法启动内容预览。".into());
    }
}

fn read_content(
    entry: &ForensicFileEntry,
    reader: Option<&EntryReader>,
    encoding_override: TextEncoding,
) -> Result<Content, String> {
    if entry.recoverability_state == "IndexSlack" || entry.sha256 == "IndexSlackOnly" {
        return Err("仅恢复到目录记录，没有可预览的文件内容。".into());
    }
    if entry.size == 0 {
        return Err("文件为空（0 B）。".into());
    }
    if entry.recoverability_state == "Overwritten" {
        return Err("原文件已被覆盖，无法预览其内容。".into());
    }
    if encoding_override != TextEncoding::Auto {
        let reader = reader.ok_or("文件所属检材不可用。")?;
        let prefix = reader.read(entry, 0, TEXT_BYTES)?;
        let (decoded, _) = decode_bytes_with_encoding(&prefix, encoding_override);
        let caption = match encoding_override {
            TextEncoding::Ascii => "按手动指定 ASCII 解码（前 32 KiB）",
            TextEncoding::Utf8 => "按手动指定 UTF-8 解码（前 32 KiB）",
            TextEncoding::Gb18030 => "按手动指定 GB18030 解码（前 32 KiB）",
            TextEncoding::Utf16Le => "按手动指定 UTF-16LE 解码（前 32 KiB）",
            TextEncoding::Auto => "",
        };
        return Ok(Content::Text(decoded, caption));
    }
    let ext = entry.extension.trim_start_matches('.').to_ascii_lowercase();
    let is_ole2_header = entry.header_hex_16.starts_with("D0 CF 11 E0");
    let is_zip_doc_header = entry.header_hex_16.starts_with("50 4B 03 04");
    if (is_ole2_header
        || (matches!(
            ext.as_str(),
            "doc" | "docx" | "xls" | "xlsx" | "ppt" | "pptx" | "tmp"
        ) && is_zip_doc_header))
        && entry.has_visible_strings
        && !entry.strings_preview.trim().is_empty()
    {
        let text = entry.strings_preview.clone();
        let label = if is_ole2_header
            && !matches!(ext.as_str(), "doc" | "docx" | "xls" | "xlsx" | "ppt" | "pptx")
        {
            "OLE2 复合文档文字摘录（来自案件索引）"
        } else {
            "文档文字摘录（来自案件索引）"
        };
        return Ok(Content::Text(text, label));
    }
    let reader = reader.ok_or("文件所属检材不可用。")?;
    let prefix = reader.read(entry, 0, TEXT_BYTES)?;
    if let Some(img_res) = decode_entry_image_with(entry, &prefix, |len| reader.read(entry, 0, len)) {
        return img_res.map(Content::Picture);
    }
    let textual = matches!(
        ext.as_str(),
        "txt" | "md" | "csv" | "ini" | "json" | "xml" | "html" | "log" | "yaml" | "yml"
    );
    let text = if let Some((encoding, skip)) = encoding_rs::Encoding::for_bom(&prefix) {
        encoding
            .decode_without_bom_handling(&prefix[skip..])
            .0
            .into_owned()
    } else {
        match std::str::from_utf8(&prefix) {
            Ok(text) => text.to_owned(),
            Err(e) if e.error_len().is_none() && entry.size > prefix.len() as u64 => {
                String::from_utf8_lossy(&prefix[..e.valid_up_to()]).into_owned()
            }
            Err(_) if textual => encoding_rs::GBK.decode(&prefix).0.into_owned(),
            Err(_) => return Err("此格式暂不支持内容预览，可查看原始数据。".into()),
        }
    };
    if text
        .chars()
        .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
    {
        return Err("文件包含二进制数据，可切换到原始数据查看。".into());
    }
    let caption = if entry.size > prefix.len() as u64 {
        "显示前 32 KiB 文本"
    } else {
        ""
    };
    Ok(Content::Text(text, caption))
}

pub(crate) fn is_supported_image_prefix(prefix: &[u8]) -> bool {
    matches!(
        image::guess_format(prefix),
        Ok(ImageFormat::Png
            | ImageFormat::Jpeg
            | ImageFormat::Bmp
            | ImageFormat::Gif
            | ImageFormat::WebP)
    )
}

pub(crate) fn try_decode_image_slice(bytes: Vec<u8>) -> Option<Result<image::RgbaImage, String>> {
    let format = image::guess_format(&bytes).ok()?;
    if !matches!(
        format,
        ImageFormat::Png
            | ImageFormat::Jpeg
            | ImageFormat::Bmp
            | ImageFormat::Gif
            | ImageFormat::WebP
    ) {
        return None;
    }
    Some(decode_image(bytes, format))
}

pub(crate) fn try_decode_entry_image(
    entry: &ForensicFileEntry,
    device: &dyn VirtualBlockDevice,
    prefix: &[u8],
) -> Option<Result<image::RgbaImage, String>> {
    decode_entry_image_with(entry, prefix, |len| read_entry_window(device, entry, 0, len))
}

fn decode_entry_image_with(
    entry: &ForensicFileEntry, prefix: &[u8], read: impl FnOnce(usize) -> Result<Vec<u8>, String>,
) -> Option<Result<image::RgbaImage, String>> {
    if entry.recoverability_state == "IndexSlack"
        || entry.sha256 == "IndexSlackOnly"
        || entry.recoverability_state == "Overwritten"
        || entry.size == 0
    {
        return None;
    }
    let format = image::guess_format(prefix).ok()?;
    if !matches!(
        format,
        ImageFormat::Png
            | ImageFormat::Jpeg
            | ImageFormat::Bmp
            | ImageFormat::Gif
            | ImageFormat::WebP
    ) {
        return Some(Err("此图片格式暂不支持内嵌预览。".into()));
    }
    if entry.size > IMAGE_BYTES {
        return Some(Err("图片超过 32 MiB 的内嵌预览上限。".into()));
    }
    let res = if prefix.len() as u64 >= entry.size {
        decode_image(prefix[..entry.size as usize].to_vec(), format)
    } else {
        read(entry.size as usize)
            .and_then(|bytes| decode_image(bytes, format))
    };
    Some(res)
}

fn decode_image(bytes: Vec<u8>, format: ImageFormat) -> Result<image::RgbaImage, String> {
    let mut reader = ImageReader::with_format(Cursor::new(bytes), format);
    let mut limits = image::Limits::default();
    limits.max_image_width = Some(16384);
    limits.max_image_height = Some(16384);
    limits.max_alloc = Some(MAX_DECODED_BYTES);
    reader.limits(limits);
    let error = |e: image::ImageError| format!("无法预览图片：{e}");
    let mut decoder = reader.into_decoder().map_err(error)?;
    let (w, h) = decoder.dimensions();
    if w == 0
        || h == 0
        || u64::from(w) * u64::from(h) > MAX_DECODED_BYTES / 4
        || decoder.total_bytes() > MAX_DECODED_BYTES
    {
        return Err("图片尺寸超过内嵌预览上限。".into());
    }
    let orientation = decoder
        .orientation()
        .unwrap_or(image::metadata::Orientation::NoTransforms);
    let image = DynamicImage::from_decoder(decoder).map_err(error)?;
    let mut image = if w > 1600 || h > 1600 {
        image.thumbnail(1600, 1600)
    } else {
        image
    };
    image.apply_orientation(orientation);
    Ok(image.into_rgba8())
}
