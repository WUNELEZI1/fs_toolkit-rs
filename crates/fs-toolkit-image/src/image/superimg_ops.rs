//! Multi-partition helpers layered on the single-partition super packer.

use fs_toolkit_base::error::Result;

use super::superimg::pack_partition;

/// Write several logical partition payloads into a super image in one call.
///
/// Semantics match [`pack_partition`]: the existing extent layout is preserved, short
/// payloads are zero-filled, and oversized/unknown partitions return `ErrorKind::Length` /
/// `ErrorKind::Invalid`. Every partition is validated against the same staged image before
/// returning, so a failure on any item returns `Err` and discards all partial writes; the
/// input slice is never modified.
pub fn pack_partitions(super_bytes: &[u8], parts: &[(&str, &[u8])]) -> Result<Vec<u8>> {
    let mut staged = super_bytes.to_vec();
    for &(name, image) in parts {
        staged = pack_partition(&staged, name, image)?;
    }
    Ok(staged)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::image::superimg::{
        LpBlockDeviceSpec, LpExtent, LpGroupSpec, LpMetadataSpec, LpPartitionSpec, build_super,
        unpack_partition,
    };
    use fs_toolkit_base::error::ErrorKind;

    fn spec() -> LpMetadataSpec {
        LpMetadataSpec {
            partitions: vec![
                LpPartitionSpec {
                    name: "system".into(),
                    attributes: 0,
                    group_index: 0,
                    extents: vec![
                        LpExtent {
                            phys_offset: 1024 * 1024,
                            size: 0x2000,
                        },
                        LpExtent {
                            phys_offset: 1024 * 1024 + 0x2000,
                            size: 0x1000,
                        },
                    ],
                },
                LpPartitionSpec {
                    name: "vendor".into(),
                    attributes: 0,
                    group_index: 0,
                    extents: vec![LpExtent {
                        phys_offset: 1024 * 1024 + 0x4000,
                        size: 0x3000,
                    }],
                },
            ],
            groups: vec![LpGroupSpec {
                name: "main".into(),
                maximum_size: 0,
            }],
            block_devices: vec![LpBlockDeviceSpec {
                first_logical_sector: 0,
                alignment: 1 << 20,
                alignment_offset: 0,
                size: 8 * 1024 * 1024,
                partition_name: "super".into(),
            }],
            logical_block_size: 4096,
            metadata_max_size: 64 * 1024,
            metadata_slot_count: 1,
        }
    }

    #[test]
    fn packs_multiple_partitions_with_zero_fill() {
        let (base, _) = build_super(&spec(), 8 * 1024 * 1024).unwrap();
        let sys = vec![0xAAu8; 0x3000];
        let ven = vec![0xBBu8; 0x3000];
        let out = pack_partitions(&base, &[("system", &sys), ("vendor", &ven)]).unwrap();
        // metadata / layout untouched
        assert_eq!(&out[..1024 * 1024], &base[..1024 * 1024]);
        assert_eq!(unpack_partition(&out, "system").unwrap(), sys);
        assert_eq!(unpack_partition(&out, "vendor").unwrap(), ven);

        // short payload zero-fills the remainder of every extent
        let short = vec![0x11u8; 0x100];
        let out2 = pack_partitions(&base, &[("system", &short)]).unwrap();
        let got = unpack_partition(&out2, "system").unwrap();
        assert_eq!(&got[..0x100], &short[..]);
        assert!(got[0x100..].iter().all(|&b| b == 0));
        // unrelated partition untouched
        assert_eq!(
            unpack_partition(&out2, "vendor").unwrap(),
            vec![0u8; 0x3000]
        );
    }

    #[test]
    fn failure_is_all_or_nothing_and_leaves_input_intact() {
        let (base, _) = build_super(&spec(), 8 * 1024 * 1024).unwrap();
        let snapshot = base.clone();
        // First partition is valid, second is oversized: whole call fails, original unchanged.
        let good = vec![0x55u8; 0x3000];
        let too_big = vec![0x66u8; 0x3001];
        let err = pack_partitions(&base, &[("system", &good), ("vendor", &too_big)]).unwrap_err();
        assert_eq!(err.error_kind(), ErrorKind::Length);
        assert_eq!(base, snapshot);
        assert_eq!(
            unpack_partition(&base, "system").unwrap(),
            vec![0u8; 0x3000]
        );

        // Unknown partition fails cleanly too.
        let err = pack_partitions(&base, &[("missing", &good)]).unwrap_err();
        assert_eq!(err.error_kind(), ErrorKind::Invalid);
        assert_eq!(base, snapshot);
    }
}
