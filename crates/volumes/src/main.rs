#![no_std]
#![no_main]

//! Divides the disk into volumes, each reached by its own `BlockDevice`. Only
//! this program and the disk driver can reach the whole disk.

use cos_sdk::{
    BLOCK_DEVICE_SCHEMA_HASH, BlockDevice, BlockDeviceClient, CapHandle, IpcError,
    dispatch_block_device,
};
use cos_std::Cap;
use cos_std::object::{InterfaceDesc, serve};
use session_proto::{
    VOLUMES_ADMIN_SCHEMA_HASH, VolumesAdmin, dispatch_volumes_admin,
    layout::{self, DISK_SECTORS},
};

static INTERFACES: [InterfaceDesc; 2] = [
    InterfaceDesc {
        schema: VOLUMES_ADMIN_SCHEMA_HASH,
        roles: 1,
        grant: true,
    },
    InterfaceDesc {
        schema: BLOCK_DEVICE_SCHEMA_HASH,
        roles: layout::VOLUMES as u64,
        grant: true,
    },
];

#[derive(Default)]
struct Disk(Option<Cap<BlockDeviceClient>>);

impl VolumesAdmin for Disk {
    fn set_disk(&mut self, disk: CapHandle) -> Result<(), IpcError> {
        let mut disk = Cap::<BlockDeviceClient>::from_raw(disk)?;
        if disk.capacity_sectors()? < DISK_SECTORS {
            return Err(IpcError::BufferTooSmall);
        }
        self.0 = Some(disk);
        Ok(())
    }
}

struct Volume<'a> {
    disk: &'a mut BlockDeviceClient,
    start: u64,
    len: u64,
}

impl Volume<'_> {
    /// Translate a range to a disk sector if all of it is inside the volume.
    fn locate(&self, sector: u64, count: u32) -> Result<u64, IpcError> {
        match sector.checked_add(count as u64) {
            Some(end) if end <= self.len => Ok(self.start + sector),
            _ => Err(IpcError::InvalidArg),
        }
    }
}

impl BlockDevice for Volume<'_> {
    fn capacity_sectors(&mut self) -> Result<u64, IpcError> {
        Ok(self.len)
    }

    fn read_sectors(&mut self, start: u64, count: u32, buf: CapHandle) -> Result<u32, IpcError> {
        self.disk
            .read_sectors(self.locate(start, count)?, count, buf)
    }

    fn write_sectors(&mut self, start: u64, count: u32, buf: CapHandle) -> Result<u32, IpcError> {
        self.disk
            .write_sectors(self.locate(start, count)?, count, buf)
    }
}

fn volumes_main() -> ! {
    let mut disk = Disk::default();
    serve(&INTERFACES, move |cx, payload, reply| {
        if cx.schema == VOLUMES_ADMIN_SCHEMA_HASH {
            let (method, cap) = (cx.method_id, cx.take_cap());
            return dispatch_volumes_admin(&mut disk, method, payload, cap, reply);
        }
        let (start, len) = layout::volume(cx.role as u32);
        let mut volume = Volume {
            disk: disk.0.as_mut().ok_or(IpcError::NotFound)?,
            start,
            len,
        };
        dispatch_block_device(&mut volume, cx.method_id, payload, cx.recv_cap(), reply)
    })
}

cos_std::object_entry!(volumes_main);
