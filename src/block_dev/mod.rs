//! Unified read-only virtual block device layer (`VirtualBlockDevice` implementations).

pub mod ewf_paged;
pub mod raw;
pub mod vhd;
pub mod vhdx;

pub use ewf_paged::EwfPagedDevice;
pub use raw::RawBlockDevice;
pub use vhd::VhdBlockDevice;
pub use vhdx::VhdxBlockDevice;
