#![no_std]
#![no_main]

use aya_ebpf::bindings::xdp_action;
use aya_ebpf::helpers::bpf_printk;
use aya_ebpf::macros::xdp;
use aya_ebpf::programs::XdpContext;

#[unsafe(link_section = "license")]
#[unsafe(no_mangle)]
pub static LICENSE: [u8; 4] = *b"GPL\0";

#[xdp]
pub fn xdp_streaming(_ctx: XdpContext) -> u32 {
    let _ = unsafe { bpf_printk!(c"streaming xdp program hit\n") };
    xdp_action::XDP_PASS
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}
