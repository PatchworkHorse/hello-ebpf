#![no_std]
#![no_main]

use aya_ebpf::bindings::xdp_action;
use aya_ebpf::helpers::bpf_printk;
use aya_ebpf::macros::xdp;
use aya_ebpf::programs::XdpContext;
use core::ptr;

#[unsafe(link_section = "license")]
#[unsafe(no_mangle)]
pub static LICENSE: [u8; 4] = *b"GPL\0";

const ETH_HDR_LEN: usize = 14;
const ETH_P_IP: u16 = 0x0800;
const ETH_TYPE_OFFSET: usize = 12;
const IPV4_MIN_HDR_LEN: usize = 20;
const IPV4_SRC_OFFSET: usize = 12;

#[xdp]

pub fn xdp_hello(ctx: XdpContext) -> u32 {
    let _ = parse_packet(&ctx);
    xdp_action::XDP_PASS
}

fn parse_packet(ctx: &XdpContext) -> Result<(), ()> {
    let start = ctx.data() as usize;
    let end = ctx.data_end() as usize;

    if start + ETH_HDR_LEN > end {
        return Err(());
    }

    let eth_proto =
        unsafe { u16::from_be(ptr::read_unaligned((start + ETH_TYPE_OFFSET) as *const u16)) };
    if eth_proto != ETH_P_IP {
        return Err(());
    }

    let ip_start = start + ETH_HDR_LEN;
    if ip_start + IPV4_MIN_HDR_LEN > end {
        return Err(());
    }

    let version_ihl = unsafe { ptr::read_unaligned(ip_start as *const u8) };
    let version = version_ihl >> 4;
    let ihl_words = (version_ihl & 0x0f) as usize;
    if version != 4 || ihl_words < 5 {
        return Err(());
    }

    let ip_hdr_len = ihl_words * 4;
    if ip_start + ip_hdr_len > end {
        return Err(());
    }

    let src_ip = unsafe {
        u32::from_be(ptr::read_unaligned(
            (ip_start + IPV4_SRC_OFFSET) as *const u32,
        ))
    };

    // Todo: fn/macro
    let o1 = ((src_ip >> 24) & 0xFF) as u8;
    let o2 = ((src_ip >> 16) & 0xFF) as u8;
    let o3 = ((src_ip >> 8) & 0xFF) as u8;
    let o4 = (src_ip & 0xFF) as u8;

    let _ = unsafe {
        bpf_printk!(
            c"Saw a packet! SRC IP: %d.%d.%d.%d\n",
            o1 as u32,
            o2 as u32,
            o3 as u32,
            o4 as u32,
        )
    };

    Ok(())
}

#[cfg(not(test))]
#[panic_handler] // (3)
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}
