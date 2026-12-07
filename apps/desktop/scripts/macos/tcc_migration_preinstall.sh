#!/bin/bash
set -u
export LC_ALL=C

# Migration is best effort. Installing the application must remain possible
# even when its old privacy records or the migration directory are unavailable.
if [[ $# -lt 3 ]]; then
    echo "CrossDesk permission migration skipped because installer arguments are missing." >&2
    exit 0
fi

INSTALL_DEST="${2%/}"
TARGET_VOL="${3%/}"
LEGACY_BUNDLE="${TARGET_VOL}${INSTALL_DEST}/CrossDesk.app"
NEW_BUNDLE="${TARGET_VOL}${INSTALL_DEST}/ufreedesk.app"

is_known_bundle_id() {
    case "$1" in
        cn.crossdesk.app|cn.crossdesk.CrossDesk|com.crossdesk.app|com.crossdesk.CrossDesk|com.kunkundi.crossdesk|com.kunkundi.CrossDesk)
            return 0 ;;
        *) return 1 ;;
    esac
}

record_tcc_migration_if_needed() {
    local bundle_path="$1"
    [[ -d "$bundle_path" ]] || return 0

    local bundle_id
    bundle_id="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleIdentifier' \
        "$bundle_path/Contents/Info.plist" 2>/dev/null || true)"
    is_known_bundle_id "$bundle_id" || return 0

    local signature
    if signature="$(/usr/bin/codesign --display --verbose=4 "$bundle_path" 2>&1)"; then
        if ! /usr/bin/grep -Fxq 'Signature=adhoc' <<< "$signature"; then
            return 0
        fi
    elif [[ "$signature" != *": code object is not signed at all" ]]; then
        echo "Could not identify the old signature for $bundle_path. Preserving migration state." >&2
        return 0
    fi

    local state_dir="${TARGET_VOL}/Library/Application Support/CrossDesk"
    if [[ "$EUID" -ne 0 || -L "$state_dir" ]]; then
        echo "Could not safely record the permission migration." >&2
        return 0
    fi
    if ! /bin/mkdir -p "$state_dir" ||
       [[ "$(/usr/bin/stat -f '%u' "$state_dir")" != 0 ]] ||
       ! /bin/chmod 755 "$state_dir"; then
        echo "Migration directory is unavailable. Use permission repair after installation." >&2
        return 0
    fi

    local temp_file
    temp_file="$(/usr/bin/mktemp "$state_dir/.permission-migration.XXXXXX")" || return 0
    local migration_id
    migration_id="$(/usr/bin/uuidgen)" || { /bin/rm -f "$temp_file"; return 0; }
    if /usr/bin/plutil -create xml1 "$temp_file" &&
       /usr/bin/plutil -insert schema -integer 1 "$temp_file" &&
       /usr/bin/plutil -insert migration_id -string "$migration_id" "$temp_file" &&
       /usr/bin/plutil -insert legacy_bundle_id -string "$bundle_id" "$temp_file" &&
       /usr/bin/plutil -insert app_path -string "${INSTALL_DEST}/ufreedesk.app" "$temp_file" &&
       /usr/bin/plutil -convert json "$temp_file" &&
       /bin/chmod 644 "$temp_file" &&
       /bin/mv -f "$temp_file" "$state_dir/permission-migration.json"; then
        echo "Recorded permission migration. Quit the old app and launch ufreedesk to continue."
    else
        /bin/rm -f "$temp_file"
        echo "Could not record permission migration. Use permission repair after installation." >&2
    fi
}

record_tcc_migration_if_needed "$NEW_BUNDLE"
record_tcc_migration_if_needed "$LEGACY_BUNDLE"

# Remove legacy /Applications/CrossDesk.app after rebrand so Finder/Launchpad
# only show /Applications/ufreedesk.app (Bundle ID cn.crossdesk.app is preserved).
if [[ -d "$LEGACY_BUNDLE" && ! -L "$LEGACY_BUNDLE" ]]; then
    LEGACY_ID="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleIdentifier' \
        "$LEGACY_BUNDLE/Contents/Info.plist" 2>/dev/null || true)"
    if is_known_bundle_id "$LEGACY_ID"; then
        /bin/rm -rf "$LEGACY_BUNDLE" || echo "Could not remove legacy $LEGACY_BUNDLE" >&2
    fi
fi

exit 0
