use crate::types::{KeyValuePair, VolumeAnalysis};
use std::ffi::OsStr;
use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// Run only the explicitly configured forensic binaries. Never resolve an executable
/// from the case, image directory, or PATH. A corrupt image must not stall ingestion.
fn run(bin: &Path, name: &str, args: &[&str], image: &Path) -> Result<String, String> {
    let tool = bin.join(format!("{name}{}", std::env::consts::EXE_SUFFIX));
    let mut command = Command::new(tool);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(0x08000000); // CREATE_NO_WINDOW
    }
    let mut child = command
        .current_dir(bin)
        .args(args)
        .arg(image)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("无法启动 {name}: {e}"))?;
    let stdout = child.stdout.take().expect("piped stdout");
    let reader = std::thread::spawn(move || {
        let mut preview = Vec::new();
        stdout
            .take(32769)
            .read_to_end(&mut preview)
            .map(|_| preview)
    });
    let start = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if start.elapsed() < Duration::from_secs(5) => {
                std::thread::sleep(Duration::from_millis(15));
            }
            result => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(result
                    .err()
                    .map_or_else(|| "超时".into(), |e| e.to_string()));
            }
        }
    };
    let bytes = reader
        .join()
        .map_err(|_| "读取输出失败")?
        .map_err(|e| e.to_string())?;
    if bytes.len() > 32768 {
        return Err("结果超过 32 KiB".into());
    }
    if !status.success() {
        return Err(format!("未识别或读取失败 ({status})"));
    }
    let lines: Vec<_> = String::from_utf8_lossy(&bytes)
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| {
            s.chars()
                .filter(|c| !c.is_control())
                .take(160)
                .collect::<String>()
        })
        .collect();
    if lines.is_empty() {
        return Err("无可识别结果".into());
    }
    let mut summary = lines
        .iter()
        .take(12)
        .cloned()
        .collect::<Vec<_>>()
        .join(" / ");
    if lines.len() > 12 {
        summary.push_str(" …");
    }
    Ok(summary)
}

/// Optional independent cross-check for a single RAW image. The native parser
/// always owns the index. TSK failures are visible metadata, never inferred facts.
pub(crate) fn annotate_raw(volume: &mut VolumeAnalysis, image: &Path) {
    let Some(dir) = std::env::var_os("SEATOOL_TSK_BIN").filter(|s| !s.is_empty()) else {
        return;
    };
    if !volume.container.format_name.starts_with("RAW (") {
        return;
    }
    let bin = Path::new(&dir);
    let add = |volume: &mut VolumeAnalysis, key: &str, value: String| {
        volume.struct_params.push(KeyValuePair {
            key: key.into(),
            value,
        });
    };
    if !bin.is_absolute() {
        add(volume, "Sleuth Kit", "SEATOOL_TSK_BIN 需要绝对路径".into());
        return;
    }
    let Ok(image) = std::path::absolute(image) else {
        add(volume, "Sleuth Kit", "无法解析镜像路径".into());
        return;
    };
    // Restrict the external probe to single-file RAW names (TSK may auto-discover
    // numbered siblings for split images, outside SeaTool's registered source).
    if !image.extension().and_then(OsStr::to_str).is_some_and(|e| {
        ["raw", "dd", "img"]
            .iter()
            .any(|ext| e.eq_ignore_ascii_case(ext))
    }) {
        return;
    }
    let unit = u64::from(volume.container.logical_sector_size.max(512));
    let sector = unit.to_string();
    let describe =
        |result: Result<String, String>| result.unwrap_or_else(|e| format!("未取得结果：{e}"));
    add(
        volume,
        "TSK mmls · 已分配分区",
        describe(run(
            bin,
            "mmls",
            &["-a", "-i", "raw", "-b", &sector],
            &image,
        )),
    );
    // SeaTool stores offsets in 512-byte sectors even for a 4Kn disk.
    let start = volume
        .bpb
        .as_ref()
        .map(|b| b.volume_start_sector)
        .filter(|s| *s > 0)
        .unwrap_or(volume.active_dbr_sector);
    let Some(offset) = start.checked_mul(512).filter(|n| n % unit == 0) else {
        add(
            volume,
            "TSK fsstat · 文件系统",
            "卷起点未按设备扇区对齐".into(),
        );
        return;
    };
    let offset = (offset / unit).to_string();
    add(
        volume,
        "TSK fsstat · 文件系统",
        describe(run(
            bin,
            "fsstat",
            &["-t", "-i", "raw", "-b", &sector, "-o", &offset],
            &image,
        )),
    );
}
