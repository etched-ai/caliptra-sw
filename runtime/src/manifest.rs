/*++

Licensed under the Apache-2.0 license.

File Name:

    manifest.rs

Abstract:

    File contains utilities related to the auth manifest.

--*/

use caliptra_auth_man_types::{AuthManifestImageMetadata, AuthManifestImageMetadataCollection};

/// Search for a metadata entry in the sorted `AuthManifestImageMetadataCollection` that matches the firmware ID.
///
/// This function performs a binary search over the first `entry_count` elements of
/// `image_metadata_list`. Only that prefix is populated and sorted by the manifest
/// verification path; the remaining slots up to the array capacity are unused
/// padding. Searching the whole array is therefore wrong on two counts: the
/// padding is not part of the sorted sequence, which breaks the binary-search
/// invariant and can make a legitimately present entry unfindable, and a padding
/// slot whose `fw_id` happens to equal `cmd_fw_id` would be returned as if it had
/// been authenticated. A zeroized slot has `fw_id == 0`, so firmware ID 0 in
/// particular could match unauthenticated padding carrying an all-zero digest.
///
/// # Arguments
///
/// * `auth_manifest_image_metadata_col` - A reference to the `AuthManifestImageMetadataCollection` containing the metadata entries.
/// * `cmd_fw_id` - The firmware ID from the command to search for.
///
/// # Returns
///
/// * `Option<&AuthManifestImageMetadata>` - Returns `Some(&AuthManifestImageMetadata)` if a matching entry is found,
///   otherwise returns `None`.
///
#[inline(never)]
pub fn find_metadata_entry(
    auth_manifest_image_metadata_col: &AuthManifestImageMetadataCollection,
    cmd_fw_id: u32,
) -> Option<&AuthManifestImageMetadata> {
    // Clamp to the array capacity as well as `entry_count`: `entry_count` is
    // validated when the manifest is installed, but clamping here keeps this
    // lookup sound on its own rather than depending on a caller-side invariant.
    let count = (auth_manifest_image_metadata_col.entry_count as usize)
        .min(auth_manifest_image_metadata_col.image_metadata_list.len());
    let entries = auth_manifest_image_metadata_col
        .image_metadata_list
        .get(..count)?;

    let index = entries
        .binary_search_by(|metadata| metadata.fw_id.cmp(&cmd_fw_id))
        .ok()?;
    entries.get(index)
}
