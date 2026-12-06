use std::fs::File;
use std::os::unix::net::UnixStream;
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::JoinHandle;

use rustix::fs::{MemfdFlags, SealFlags, fcntl_add_seals, memfd_create};
use vhost::vhost_user::BackendReqHandler;
use vhost::vhost_user::message::{VhostUserInflight, VhostUserMemoryRegion};
use voidport_vhost::backend::{Address, Backend, Handler, Result};

use super::Device;
use crate::server::Server;

const PAGE: u64 = 0x1000;
const RAM: u64 = 0;
const RENDER_NODE: u64 = 0x1_0000_0000;
const SHRINKABLE: u64 = 0x2_0000_0000;

/// A message about the guest memory that reached voidportd, by the guest
/// address and size of each region it names.
#[derive(Clone, Debug, PartialEq, Eq)]
enum MemoryMessage {
    Table(Vec<(u64, u64)>),
    Add(u64, u64),
    Remove(u64, u64),
}

/// voidportd as the keeper sees it: it takes every message and records the
/// ones about the guest memory.
#[derive(Default)]
struct Recorder {
    received: Vec<MemoryMessage>,
}

fn span(region: &VhostUserMemoryRegion) -> (u64, u64) {
    (region.guest_phys_addr, region.memory_size)
}

impl Backend for Recorder {
    fn set_owner(&mut self) -> Result<()> {
        Ok(())
    }

    fn reset_owner(&mut self) -> Result<()> {
        Ok(())
    }

    fn set_features(&mut self, _features: u64) -> Result<()> {
        Ok(())
    }

    fn set_mem_table(
        &mut self,
        regions: &[VhostUserMemoryRegion],
        _files: Vec<File>,
    ) -> Result<()> {
        self.received
            .push(MemoryMessage::Table(regions.iter().map(span).collect()));
        Ok(())
    }

    fn add_mem_region(&mut self, region: &VhostUserMemoryRegion, _file: File) -> Result<()> {
        let (guest, size) = span(region);
        self.received.push(MemoryMessage::Add(guest, size));
        Ok(())
    }

    fn remove_mem_region(&mut self, region: &VhostUserMemoryRegion) -> Result<()> {
        let (guest, size) = span(region);
        self.received.push(MemoryMessage::Remove(guest, size));
        Ok(())
    }

    fn set_vring_num(&mut self, _index: u8, _size: u16) -> Result<()> {
        Ok(())
    }

    fn set_vring_addr(&mut self, _index: u8, _address: Address) -> Result<()> {
        Ok(())
    }

    fn set_vring_base(&mut self, _index: u8, _base: u16) -> Result<()> {
        Ok(())
    }

    fn get_vring_base(&mut self, _index: u8) -> Result<u16> {
        Ok(0)
    }

    fn set_vring_kick(&mut self, _index: u8, _kick: File) -> Result<()> {
        Ok(())
    }

    fn set_vring_call(&mut self, _index: u8, _call: Option<File>) -> Result<()> {
        Ok(())
    }

    fn set_vring_err(&mut self, _index: u8, _err: Option<File>) -> Result<()> {
        Ok(())
    }

    fn set_vring_enable(&mut self, _index: u8, _enable: bool) -> Result<()> {
        Ok(())
    }

    fn set_inflight_fd(&mut self, _description: &VhostUserInflight, _file: File) -> Result<()> {
        Ok(())
    }
}

/// A recording voidportd serving its end of a connection on a thread of its
/// own until the keeper lets the connection go.
struct Voidportd {
    recorder: Arc<Mutex<Handler<Recorder>>>,
    thread: JoinHandle<()>,
}

impl Voidportd {
    fn start() -> (Self, Server) {
        let (keeper, voidportd) = UnixStream::pair().expect("a socket pair");
        let recorder = Arc::new(Mutex::new(Handler::new(Recorder::default())));
        let backend = Arc::clone(&recorder);
        let thread = std::thread::spawn(move || {
            let mut requests = BackendReqHandler::from_stream(voidportd, backend);
            while requests.handle_request().is_ok() {}
        });
        let server = Server::negotiate(keeper, false).expect("the features are agreed");
        (Self { recorder, thread }, server)
    }

    /// What reached voidportd once the keeper let it go.
    fn received(self) -> Vec<MemoryMessage> {
        self.thread
            .join()
            .expect("voidportd serves until the keeper lets it go");
        let mut recorder = self.recorder.lock().unwrap_or_else(PoisonError::into_inner);
        recorder.backend().received.clone()
    }
}

fn memory_file(sealed: bool) -> File {
    let file = File::from(
        memfd_create(
            "voidport-keeper-test",
            MemfdFlags::CLOEXEC | MemfdFlags::ALLOW_SEALING,
        )
        .expect("a memfd"),
    );
    file.set_len(PAGE).expect("the memfd takes its length");
    if sealed {
        fcntl_add_seals(&file, SealFlags::SHRINK).expect("sealed");
    }
    file
}

/// A character device, as the render node another device of QEMU maps,
/// which reports a length of zero.
fn character_device() -> File {
    File::open("/dev/null").expect("a character device")
}

fn page_region(guest: u64, frontend: u64) -> VhostUserMemoryRegion {
    VhostUserMemoryRegion::new(guest, PAGE, frontend, 0)
}

fn ram() -> VhostUserMemoryRegion {
    page_region(RAM, 0x7f00_0000_0000)
}

/// The regions another device of QEMU maps into its BAR: one from a render
/// node and one from a memory file that can still shrink.
fn foreign_regions() -> [(VhostUserMemoryRegion, File); 2] {
    [
        (
            page_region(RENDER_NODE, 0x7f80_0000_0000),
            character_device(),
        ),
        (
            page_region(SHRINKABLE, 0x7f90_0000_0000),
            memory_file(false),
        ),
    ]
}

#[test]
fn a_region_qemu_adds_that_cannot_be_mapped_is_taken_without_reaching_voidportd() {
    let (voidportd, server) = Voidportd::start();
    let mut device = Device::new(None, None);
    device
        .hand_over(server)
        .expect("voidportd takes the device");

    device
        .add_mem_region(&ram(), memory_file(true))
        .expect("the guest RAM is added");
    for (region, file) in foreign_regions() {
        device
            .add_mem_region(&region, file)
            .expect("the region is taken");
    }
    for (region, _) in foreign_regions() {
        device
            .remove_mem_region(&region)
            .expect("the region is removed");
    }
    assert!(device.connected(), "voidportd still runs the device");
    device
        .remove_mem_region(&ram())
        .expect("the guest RAM is removed");
    assert!(device.end().is_none());

    assert_eq!(
        voidportd.received(),
        [
            MemoryMessage::Add(RAM, PAGE),
            MemoryMessage::Remove(RAM, PAGE)
        ]
    );
}

#[test]
fn a_region_qemu_removes_that_was_never_added_fails_the_message() {
    let mut device = Device::new(None, None);
    let [(render_node, file), (shrinkable, _)] = foreign_regions();
    device
        .add_mem_region(&render_node, file)
        .expect("the region is taken");
    assert!(device.remove_mem_region(&shrinkable).is_err());
    device
        .remove_mem_region(&render_node)
        .expect("the region left unmapped is removed");
    assert!(device.remove_mem_region(&render_node).is_err());
}

#[test]
fn a_memory_table_reaches_voidportd_with_only_the_regions_the_keeper_maps() {
    let (voidportd, server) = Voidportd::start();
    let mut device = Device::new(None, None);
    device
        .hand_over(server)
        .expect("voidportd takes the device");

    let [(render_node, render_file), (shrinkable, shrinkable_file)] = foreign_regions();
    device
        .set_mem_table(
            &[render_node, ram(), shrinkable],
            vec![render_file, memory_file(true), shrinkable_file],
        )
        .expect("the table is taken");
    assert!(device.connected(), "voidportd still runs the device");
    assert!(device.end().is_none());

    assert_eq!(
        voidportd.received(),
        [MemoryMessage::Table(vec![(RAM, PAGE)])]
    );
}

#[test]
fn a_memory_table_the_keeper_maps_nothing_of_removes_the_regions_voidportd_was_handed() {
    let (voidportd, server) = Voidportd::start();
    let mut device = Device::new(None, None);
    device
        .hand_over(server)
        .expect("voidportd takes the device");

    let [(render_node, render_file), _] = foreign_regions();
    device
        .set_mem_table(&[render_node], vec![render_file])
        .expect("a table without a region to hand on is taken");
    device
        .set_mem_table(&[ram()], vec![memory_file(true)])
        .expect("the table of the guest RAM is taken");
    let [(render_node, render_file), (shrinkable, shrinkable_file)] = foreign_regions();
    device
        .set_mem_table(
            &[render_node, shrinkable],
            vec![render_file, shrinkable_file],
        )
        .expect("a table without a region to hand on is taken");
    assert!(device.connected(), "voidportd still runs the device");
    assert!(device.end().is_none());

    assert_eq!(
        voidportd.received(),
        [
            MemoryMessage::Table(vec![(RAM, PAGE)]),
            MemoryMessage::Remove(RAM, PAGE)
        ]
    );
}

#[test]
fn a_hand_over_to_voidportd_replays_only_the_regions_the_keeper_maps() {
    let mut device = Device::new(None, None);
    device
        .add_mem_region(&ram(), memory_file(true))
        .expect("the guest RAM is added");
    for (region, file) in foreign_regions() {
        device
            .add_mem_region(&region, file)
            .expect("the region is taken");
    }

    let (voidportd, server) = Voidportd::start();
    device
        .hand_over(server)
        .expect("voidportd takes the device");
    assert!(device.end().is_none());

    assert_eq!(voidportd.received(), [MemoryMessage::Add(RAM, PAGE)]);
}
