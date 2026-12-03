//! Virtual multi-disk RAID / JBOD read-only block device reassembly (`CompositeBlockDevice`).

use crate::block_dev::open_image_device;
use crate::types::{CompositeDiskConfig, CompositeLayout, ContainerInfo, VirtualBlockDevice};
use std::path::{Path, PathBuf};
use std::sync::Arc;

const DEFAULT_STRIPE_BYTES: u64 = 64 * 1024;

/// Read-only virtual block device composing multiple disk images (JBOD, RAID 0, RAID 5).
pub struct CompositeBlockDevice {
    config: CompositeDiskConfig,
    members: Vec<Option<Arc<dyn VirtualBlockDevice>>>,
    info: ContainerInfo,
    logical_size: u64,
    sector_size: u32,
    stripe_size: u64,
    backing: Vec<PathBuf>,
}

impl CompositeBlockDevice {
    /// Opens a virtual composite disk strictly read-only from `config`.
    /// Empty member slots (`""`) are allowed for RAID 5 single-disk degraded XOR reconstruction.
    pub fn open(config: &CompositeDiskConfig) -> Result<Self, String> {
        if config.member_paths.len() < 2 {
            return Err("复合磁盘阵列至少需要 2 个成员镜像。".to_string());
        }
        let stripe_size = if config.stripe_size_bytes == 0 {
            DEFAULT_STRIPE_BYTES
        } else {
            config.stripe_size_bytes
        };

        let mut members: Vec<Option<Arc<dyn VirtualBlockDevice>>> =
            Vec::with_capacity(config.member_paths.len());
        let mut backing: Vec<PathBuf> = Vec::new();
        let mut missing_count = 0usize;
        let mut sector_size = 512u32;

        for raw in &config.member_paths {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                missing_count += 1;
                members.push(None);
                continue;
            }
            let p = Path::new(trimmed);
            let dev = open_image_device(p)?;
            sector_size = dev.sector_size().max(512);
            for bp in dev.backing_paths() {
                if !backing.contains(bp) {
                    backing.push(bp.clone());
                }
            }
            if dev.backing_paths().is_empty() && !backing.iter().any(|member| member == p) {
                backing.push(p.to_path_buf());
            }
            members.push(Some(dev));
        }

        let is_raid5 = matches!(
            config.layout,
            CompositeLayout::Raid5LeftSymmetric
                | CompositeLayout::Raid5RightSymmetric
                | CompositeLayout::Raid5LeftAsync
                | CompositeLayout::Raid5RightAsync
        );
        if is_raid5 {
            if config.member_paths.len() < 3 {
                return Err("RAID 5 阵列至少需要 3 个成员槽位。".to_string());
            }
            if missing_count > 1 {
                return Err(format!(
                    "RAID 5 最多容忍缺失 1 块盘，当前缺失 {missing_count} 块，无法重组。"
                ));
            }
        } else if missing_count > 0 {
            return Err(format!(
                "{} 布局不支持缺盘降级（缺失 {missing_count} 块）。",
                config.layout.display_label()
            ));
        }

        let usable_sizes: Vec<u64> = members
            .iter()
            .filter_map(|m| m.as_ref())
            .map(|d| d.logical_size().saturating_sub(config.data_offset_bytes))
            .collect();
        let min_usable = usable_sizes.iter().copied().min().unwrap_or(0);
        let n_disks = members.len() as u64;

        let logical_size = match config.layout {
            CompositeLayout::Jbod => usable_sizes.iter().copied().sum(),
            CompositeLayout::Raid0 => {
                let stripes = min_usable / stripe_size;
                stripes.saturating_mul(stripe_size).saturating_mul(n_disks)
            }
            CompositeLayout::Raid5LeftSymmetric
            | CompositeLayout::Raid5RightSymmetric
            | CompositeLayout::Raid5LeftAsync
            | CompositeLayout::Raid5RightAsync => {
                let stripes = min_usable / stripe_size;
                stripes
                    .saturating_mul(stripe_size)
                    .saturating_mul(n_disks.saturating_sub(1))
            }
        };

        let info = ContainerInfo {
            format_name: format!(
                "Composite {} ({} disks)",
                config.layout.display_label(),
                members.len()
            ),
            logical_size,
            logical_sector_size: sector_size,
            ..Default::default()
        };

        Ok(Self {
            config: config.clone(),
            members,
            info,
            logical_size,
            sector_size,
            stripe_size,
            backing,
        })
    }

    /// Reconstructs bytes from a single RAID-5 disk or via XOR of the remaining N-1 disks.
    fn read_raid5_stripe_slice(
        &self,
        disk_idx: usize,
        disk_offset: u64,
        out: &mut [u8],
    ) -> Result<(), String> {
        if let Some(Some(dev)) = self.members.get(disk_idx) {
            return dev.read_exact_at(disk_offset, out);
        }
        // Degraded mode: XOR all surviving disks
        out.fill(0);
        let mut scratch = vec![0u8; out.len()];
        for (idx, member) in self.members.iter().enumerate() {
            if idx == disk_idx {
                continue;
            }
            let dev = member
                .as_ref()
                .ok_or_else(|| "RAID 5 降级读取失败：存在多块缺失磁盘。".to_string())?;
            dev.read_exact_at(disk_offset, &mut scratch)?;
            for (dst, src) in out.iter_mut().zip(scratch.iter()) {
                *dst ^= *src;
            }
        }
        Ok(())
    }

    fn map_raid5(&self, stripe_group: u64, data_col: u64) -> usize {
        let n = self.members.len() as u64;
        let parity_disk = match self.config.layout {
            CompositeLayout::Raid5LeftSymmetric | CompositeLayout::Raid5LeftAsync => {
                (n - 1) - (stripe_group % n)
            }
            CompositeLayout::Raid5RightSymmetric | CompositeLayout::Raid5RightAsync => {
                stripe_group % n
            }
            _ => 0,
        };
        let disk_idx = match self.config.layout {
            CompositeLayout::Raid5LeftSymmetric | CompositeLayout::Raid5RightSymmetric => {
                (parity_disk + 1 + data_col) % n
            }
            CompositeLayout::Raid5LeftAsync | CompositeLayout::Raid5RightAsync => {
                if data_col < parity_disk {
                    data_col
                } else {
                    data_col + 1
                }
            }
            _ => data_col % n,
        };
        disk_idx as usize
    }
}

impl VirtualBlockDevice for CompositeBlockDevice {
    fn logical_size(&self) -> u64 {
        self.logical_size
    }

    fn sector_size(&self) -> u32 {
        self.sector_size
    }

    fn container_info(&self) -> &ContainerInfo {
        &self.info
    }

    fn backing_paths(&self) -> &[PathBuf] {
        &self.backing
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, String> {
        if offset >= self.logical_size || buf.is_empty() {
            return Ok(0);
        }
        let target_len = (buf.len() as u64).min(self.logical_size - offset) as usize;
        let mut done = 0usize;

        while done < target_len {
            let cur = offset + done as u64;
            let remain = target_len - done;

            match self.config.layout {
                CompositeLayout::Jbod => {
                    let mut base = 0u64;
                    let mut hit = false;
                    for m in self.members.iter().flatten() {
                        let usable = m
                            .logical_size()
                            .saturating_sub(self.config.data_offset_bytes);
                        if cur < base.saturating_add(usable) {
                            let local_off = cur - base + self.config.data_offset_bytes;
                            let avail = (base + usable - cur).min(remain as u64) as usize;
                            m.read_exact_at(local_off, &mut buf[done..done + avail])?;
                            done += avail;
                            hit = true;
                            break;
                        }
                        base = base.saturating_add(usable);
                    }
                    if !hit {
                        break;
                    }
                }
                CompositeLayout::Raid0 => {
                    let n = self.members.len() as u64;
                    let stripe_idx = cur / self.stripe_size;
                    let in_stripe = cur % self.stripe_size;
                    let disk_idx = (stripe_idx % n) as usize;
                    let row = stripe_idx / n;
                    let disk_off = self
                        .config
                        .data_offset_bytes
                        .saturating_add(row.saturating_mul(self.stripe_size))
                        .saturating_add(in_stripe);
                    let avail = (self.stripe_size - in_stripe).min(remain as u64) as usize;
                    let dev = self.members[disk_idx]
                        .as_ref()
                        .ok_or_else(|| "RAID 0 成员盘不可用".to_string())?;
                    dev.read_exact_at(disk_off, &mut buf[done..done + avail])?;
                    done += avail;
                }
                CompositeLayout::Raid5LeftSymmetric
                | CompositeLayout::Raid5RightSymmetric
                | CompositeLayout::Raid5LeftAsync
                | CompositeLayout::Raid5RightAsync => {
                    let n_data = (self.members.len() as u64).saturating_sub(1);
                    let group_bytes = self.stripe_size.saturating_mul(n_data);
                    let stripe_group = cur / group_bytes;
                    let in_group = cur % group_bytes;
                    let data_col = in_group / self.stripe_size;
                    let in_stripe = in_group % self.stripe_size;
                    let disk_idx = self.map_raid5(stripe_group, data_col);
                    let disk_off = self
                        .config
                        .data_offset_bytes
                        .saturating_add(stripe_group.saturating_mul(self.stripe_size))
                        .saturating_add(in_stripe);
                    let avail = (self.stripe_size - in_stripe).min(remain as u64) as usize;
                    self.read_raid5_stripe_slice(
                        disk_idx,
                        disk_off,
                        &mut buf[done..done + avail],
                    )?;
                    done += avail;
                }
            }
        }

        Ok(done)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn composite_jbod_raid0_and_raid5_degraded_xor_read() {
        let tmp = TempDir::new().unwrap();
        let stripe = 512u64;

        // 1. JBOD across 2 disks (2048B + 2048B)
        let d0_path = tmp.path().join("jbod0.img");
        let d1_path = tmp.path().join("jbod1.img");
        std::fs::write(&d0_path, vec![0xAAu8; 2048]).unwrap();
        std::fs::write(&d1_path, vec![0xBBu8; 2048]).unwrap();
        let jbod = CompositeBlockDevice::open(&CompositeDiskConfig {
            layout: CompositeLayout::Jbod,
            stripe_size_bytes: stripe,
            data_offset_bytes: 0,
            member_paths: vec![
                d0_path.to_string_lossy().to_string(),
                d1_path.to_string_lossy().to_string(),
            ],
            member_source_ids: Vec::new(),
        })
        .unwrap();
        assert_eq!(jbod.logical_size(), 4096);
        let mut cross = [0u8; 1024];
        jbod.read_exact_at(1536, &mut cross).unwrap();
        assert!(cross[..512].iter().all(|&b| b == 0xAA));
        assert!(cross[512..].iter().all(|&b| b == 0xBB));

        // 2. RAID 0 across 2 disks
        let r0_a = tmp.path().join("r0a.img");
        let r0_b = tmp.path().join("r0b.img");
        let mut buf_a = vec![0u8; 2048];
        let mut buf_b = vec![0u8; 2048];
        buf_a[0..512].fill(0x11);
        buf_b[0..512].fill(0x22);
        buf_a[512..1024].fill(0x33);
        buf_b[512..1024].fill(0x44);
        std::fs::write(&r0_a, &buf_a).unwrap();
        std::fs::write(&r0_b, &buf_b).unwrap();
        let raid0 = CompositeBlockDevice::open(&CompositeDiskConfig {
            layout: CompositeLayout::Raid0,
            stripe_size_bytes: stripe,
            data_offset_bytes: 0,
            member_paths: vec![
                r0_a.to_string_lossy().to_string(),
                r0_b.to_string_lossy().to_string(),
            ],
            member_source_ids: Vec::new(),
        })
        .unwrap();
        let mut out0 = [0u8; 2048];
        raid0.read_exact_at(0, &mut out0).unwrap();
        assert!(out0[0..512].iter().all(|&b| b == 0x11));
        assert!(out0[512..1024].iter().all(|&b| b == 0x22));
        assert!(out0[1024..1536].iter().all(|&b| b == 0x33));
        assert!(out0[1536..2048].iter().all(|&b| b == 0x44));

        // 3. RAID 5 Left-Symmetric (3 disks, degraded with disk 1 missing)
        // Group 0: P=disk2, D0=disk0, D1=disk1
        // Group 1: P=disk1, D0=disk2, D1=disk0
        let mut m0 = vec![0u8; 2048];
        let mut m1 = vec![0u8; 2048];
        let mut m2 = vec![0u8; 2048];
        let d00 = vec![0x5Au8; 512];
        let d01 = vec![0xC3u8; 512];
        let p0: Vec<u8> = d00.iter().zip(&d01).map(|(a, b)| a ^ b).collect();
        m0[0..512].copy_from_slice(&d00);
        m1[0..512].copy_from_slice(&d01);
        m2[0..512].copy_from_slice(&p0);

        let d10 = vec![0x7Eu8; 512];
        let d11 = vec![0x91u8; 512];
        let p1: Vec<u8> = d10.iter().zip(&d11).map(|(a, b)| a ^ b).collect();
        m2[512..1024].copy_from_slice(&d10);
        m0[512..1024].copy_from_slice(&d11);
        m1[512..1024].copy_from_slice(&p1);

        let p_m0 = tmp.path().join("r5_0.img");
        let p_m1 = tmp.path().join("r5_1.img");
        let p_m2 = tmp.path().join("r5_2.img");
        std::fs::write(&p_m0, &m0).unwrap();
        std::fs::write(&p_m1, &m1).unwrap();
        std::fs::write(&p_m2, &m2).unwrap();

        let raid5_full = CompositeBlockDevice::open(&CompositeDiskConfig {
            layout: CompositeLayout::Raid5LeftSymmetric,
            stripe_size_bytes: stripe,
            data_offset_bytes: 0,
            member_paths: vec![
                p_m0.to_string_lossy().to_string(),
                p_m1.to_string_lossy().to_string(),
                p_m2.to_string_lossy().to_string(),
            ],
            member_source_ids: Vec::new(),
        })
        .unwrap();
        let mut full_out = [0u8; 2048];
        raid5_full.read_exact_at(0, &mut full_out).unwrap();
        assert_eq!(&full_out[0..512], &d00[..]);
        assert_eq!(&full_out[512..1024], &d01[..]);
        assert_eq!(&full_out[1024..1536], &d10[..]);
        assert_eq!(&full_out[1536..2048], &d11[..]);

        // Degraded RAID 5 with slot 1 missing ("")
        let raid5_deg = CompositeBlockDevice::open(&CompositeDiskConfig {
            layout: CompositeLayout::Raid5LeftSymmetric,
            stripe_size_bytes: stripe,
            data_offset_bytes: 0,
            member_paths: vec![
                p_m0.to_string_lossy().to_string(),
                String::new(),
                p_m2.to_string_lossy().to_string(),
            ],
            member_source_ids: Vec::new(),
        })
        .unwrap();
        let mut deg_out = [0u8; 2048];
        raid5_deg.read_exact_at(0, &mut deg_out).unwrap();
        assert_eq!(&deg_out[..], &full_out[..]);
    }
}
