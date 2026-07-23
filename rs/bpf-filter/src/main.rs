#![no_std]
#![no_main]

use aya_ebpf::bindings::{BPF_FIB_LKUP_RET_NO_SRC_ADDR, xdp_action};
use aya_ebpf::helpers::bpf_printk;
use aya_ebpf::macros::xdp;
use aya_ebpf::maps::Array;
use aya_ebpf::programs::XdpContext;
use aya_ebpf::{macros::map, maps::HashMap};
use core::ptr::{self, read_unaligned};

#[unsafe(link_section = "license")]
#[unsafe(no_mangle)]
pub static LICENSE: [u8; 4] = *b"GPL\0";

const ETH_HDR_LEN: usize = 14; // Total Ethernet header length
const ETH_P_IP: u16 = 0x0800; // IPv4 EtherType
const ETH_P_IPV6: u16 = 0x86DD; // IPv6 EtherType
const ETH_TYPE_OFFSET: usize = 12; 
const IPV4_SRC_OFFSET: usize = 12; // Not accounting for VLAN tagging
const IPV6_SRC_OFFSET: usize = 8;

#[map]
static IP_ACTIONS: HashMap<u128, u32> = HashMap::with_max_entries(1024, 0);

#[xdp]
pub fn xdp_bpf_filter(_ctx: XdpContext) -> u32 {
    // Todo: Extract source IP, match XDP action, profit.

    // Pass by default
    xdp_action::XDP_PASS
}

fn get_src_addr(ctx: &XdpContext) -> Result<u128, ()> {
    let start = ctx.data() as usize;
    let end: usize = ctx.data_end() as usize;

    // Bounds check
    if start + ETH_HDR_LEN > end {
        return Err(());
    }

    // Start by getting the EtherType (IPv4 / IPv6)
    // We'll match on this to read the source address

    // Create an immutable pointer at the start of our EtherType field
    // (Remember: "start" is derived from XDP context)
    let eth_type_addr = (start + ETH_TYPE_OFFSET) as *const u16;

    // Read out a big endian u16, unaligned since this is network traffic
    let eth_type_be = unsafe { read_unaligned(eth_type_addr) };

    // Invert endianness
    let eth_type = u16::from_be(eth_type_be);

    match eth_type { 
        ETH_P_IP => { 
            let src_offset: usize = ETH_HDR_LEN + IPV4_SRC_OFFSET; 

            if start + src_offset + core::mem::size_of::<u32>() > end { 
                return Err(())  
            }

            let src_addr = (start+src_offset) as *const u32;
            let src_ip_be = unsafe {read_unaligned(src_addr) };
            let src_ip = u32::from_be(src_ip_be);

            // Create an RFC 4291 compliant "IPv4-Mapped IPv6 address" by: 
            // Shift 0xffff 32 bits into a u128, creating 80 bits of 0s followed by 16 bits of 1s 
            // Cast our v4 source address to u128, OR it onto our prefix
            Ok(((0xffff as u128) << 32 | (src_ip as u128)))
        }

        ETH_P_IPV6 {
            // Todo
        }
    }
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}
