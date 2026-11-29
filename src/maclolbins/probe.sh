#!/bin/bash
# Guest-side collector, run as /bin/bash -s on the target. Read-only: it never writes outside
# its own temp directory. It inventories the top-level executables of the target's default PATH,
# built the way path_helper builds it, plus stock macOS helpers outside default PATH. Inputs are
# newline-separated variables set by the host preamble:
#   LOLBINS_PATH_SOURCES  files listing PATH directories, or directories of such files read in
#                         name order (normally /etc/paths and /etc/paths.d)
#   LOLBINS_SYMBOLS       imported symbol names the capability rules look for
#   LOLBINS_EXTRA_PATHS   optional override of extra off-PATH executable paths to probe
# Output is one tab-separated record per line; maclolbins/probe.py documents and parses it.
set -euo pipefail

: "${LOLBINS_PATH_SOURCES?set LOLBINS_PATH_SOURCES to newline-separated files or directories}"
: "${LOLBINS_SYMBOLS?set LOLBINS_SYMBOLS to newline-separated symbol names}"

# Stock macOS administration and framework helpers outside the default PATH.
DEFAULT_EXTRA_PATHS=(
	"/usr/libexec/PlistBuddy"
	"/usr/libexec/ApplicationFirewall/socketfilterfw"
	"/System/Library/Frameworks/JavaScriptCore.framework/Versions/Current/Helpers/jsc"
	"/System/Library/Frameworks/CoreServices.framework/Versions/A/Frameworks/LaunchServices.framework/Versions/A/Support/lsregister"
	"/System/Library/CoreServices/RemoteManagement/ARDAgent.app/Contents/Resources/kickstart"
	"/System/Applications/Utilities/Script Editor.app/Contents/MacOS/Script Editor"
)

oneline() { tr '\t\n' '  ' | LC_ALL=C sed 's/[[:space:]]*$//'; }
b64() { base64 | tr -d '\n'; }
emit_fact() { printf 'H\t%s\t%s\n' "$1" "$(printf '%s' "$2" | oneline)"; }

collect_facts() {
	emit_fact collected_at "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
	emit_fact product_version "$(sw_vers -productVersion)"
	emit_fact build_version "$(sw_vers -buildVersion)"
	emit_fact kernel "$(uname -r)"
	emit_fact arch "$(uname -m)"
	emit_fact hostname "$(hostname)"
	emit_fact user "$(id -un)"
	emit_fact groups "$(id -Gn)"
	emit_fact sip "$(csrutil status 2>&1 || true)"
	emit_fact gatekeeper "$(spctl --status 2>&1 || true)"
	emit_fact developer_dir "$(xcode-select -p 2>/dev/null || echo none)"
}

# The default PATH: each source file's lines in order, each source directory's files in name
# order, first occurrence of a directory wins. This is close to what path_helper does.
list_path_dirs() {
	local source file
	while IFS= read -r source; do
		if [ -d "$source" ]; then
			for file in "$source"/*; do
				if [ -f "$file" ]; then grep -vE '^[[:space:]]*(#|$)' "$file" || true; fi
			done
		elif [ -f "$source" ]; then
			grep -vE '^[[:space:]]*(#|$)' "$source" || true
		fi
	done <<<"$LOLBINS_PATH_SOURCES" | awk '!seen[$0]++'
}

list_candidates() {
	local dir extra
	while IFS= read -r dir; do
		[ -d "$dir" ] || continue
		find "$dir" -maxdepth 1 \( -type f -o -type l \) -perm +111 -print 2>/dev/null || true
	done <"$WORK/path_dirs"
	if [ "${LOLBINS_EXTRA_PATHS+set}" = "set" ]; then
		while IFS= read -r extra; do
			[ -n "$extra" ] || continue
			if [ -x "$extra" ] && [ ! -d "$extra" ]; then printf '%s\n' "$extra"; fi
		done <<<"$LOLBINS_EXTRA_PATHS"
	else
		for extra in "${DEFAULT_EXTRA_PATHS[@]}"; do
			if [ -x "$extra" ] && [ ! -d "$extra" ]; then printf '%s\n' "$extra"; fi
		done
	fi
}

# Capability evidence for a compiled binary: the symbol names the catalog asks about and the
# system library paths found anywhere in the file. Usually these are imports and load commands,
# but a symbol the binary defines or a name in a text string matches too.
emit_evidence() {
	local path=$1 tokens
	tokens=$(LC_ALL=C grep -aoE '[A-Za-z0-9_$./+-]{4,}' "$path" 2>/dev/null |
		awk 'NR == FNR { want[$0] = 1; next }
			($0 in want) || /^\/(usr\/lib|System\/Library)\/.*(\.dylib$|\.framework\/)/' \
			"$WORK/symbols" - | sort -u || true)
	printf 'C\t%s\t%s\n' "$path" "$(printf '%s' "$tokens" | b64)"
}

emit_stats() {
	[ -s "$1" ] || return 0
	tr '\n' '\0' <"$1" | xargs -0 stat -L -f 'P%t%Sp%t%Su%t%Sg%t%z%t%Sf%t%N' 2>/dev/null || true
}

# Text columns are stripped of tabs and newlines so every grant stays one record.
TCC_QUERY="SELECT replace(replace(service, char(9), ' '), char(10), ' '),
	replace(replace(client, char(9), ' '), char(10), ' '), client_type, auth_value,
	replace(replace(indirect_object_identifier, char(9), ' '), char(10), ' ') FROM access;"

# Read-only: sqlite3 opens each TCC database with -readonly. Reading needs Full Disk Access, so
# a database the probe cannot open is reported as unreadable rather than failing the scan.
collect_tcc() {
	local scope db rows
	for scope in system user; do
		if [ "$scope" = system ]; then
			db="/Library/Application Support/com.apple.TCC/TCC.db"
		else
			db="$HOME/Library/Application Support/com.apple.TCC/TCC.db"
		fi
		if [ ! -e "$db" ]; then
			printf 'D\t%s\tmissing\t%s\n' "$scope" "$db"
			continue
		fi
		if rows=$(/usr/bin/sqlite3 -readonly -separator $'\t' "$db" "$TCC_QUERY" 2>"$WORK/tcc.err"); then
			printf 'D\t%s\tok\t%s\n' "$scope" "$db"
			if [ -n "$rows" ]; then printf '%s\n' "$rows" | sed "s/^/T\t$scope\t/"; fi
		else
			printf 'D\t%s\tunreadable\t%s\n' "$scope" "$(oneline <"$WORK/tcc.err")"
		fi
	done
}

emit_hashes() {
	[ -s "$1" ] || return 0
	tr '\n' '\0' <"$1" | xargs -0 shasum -a 256 2>/dev/null |
		awk '{ hash = $1; sub(/^[0-9a-f]+ [ *]/, ""); printf "S\t%s\t%s\n", hash, $0 }' || true
}

# Collect man-page summaries by reading prebuilt whatis files or running makewhatis once per
# manpath directory into $WORK, then filtering for the inventoried binary names. Avoids whatis(1)
# invoking makewhatis once per argument on macOS versions without /usr/share/man/whatis.
emit_summaries() {
	local paths_file=$1 manpath locales dir loc used_index=0
	[ -s "$paths_file" ] || return 0
	{
		echo __lolbins_none__
		sed 's|.*/||' "$paths_file" | awk '!/ /' | sort -u
	} >"$WORK/whatis.names"
	manpath=$(manpath -q 2>/dev/null || true)
	[ -n "$manpath" ] || manpath=/usr/share/man
	locales=$(manpath -L -q 2>/dev/null || true)
	: >"$WORK/whatis.index"
	while IFS= read -r dir; do
		[ -n "$dir" ] && [ -d "$dir" ] || continue
		if [ -f "$dir/whatis" ] && [ -r "$dir/whatis" ]; then
			cat "$dir/whatis" 2>/dev/null >>"$WORK/whatis.index" || true
			used_index=1
		elif [ -x /usr/libexec/makewhatis.local ]; then
			/usr/libexec/makewhatis.local "-o /dev/fd/1" "$dir" 2>/dev/null >>"$WORK/whatis.index" || true
			used_index=1
		elif [ -x /usr/libexec/makewhatis ]; then
			/usr/libexec/makewhatis -o /dev/fd/1 "$dir" 2>/dev/null >>"$WORK/whatis.index" || true
			used_index=1
		fi
		if [ -n "$locales" ]; then
			while IFS= read -r loc; do
				[ -n "$loc" ] || continue
				if [ -f "$dir/$loc/whatis" ] && [ -r "$dir/$loc/whatis" ]; then
					cat "$dir/$loc/whatis" 2>/dev/null >>"$WORK/whatis.index" || true
					used_index=1
				fi
			done <<<"$(printf '%s\n' "$locales" | tr ':' '\n')"
		fi
	done <<<"$(printf '%s\n' "$manpath" | tr ':' '\n')"
	if [ "$used_index" = 0 ]; then
		sed 's|.*/||' "$paths_file" | awk '!/ /' | sort -u | tr '\n' '\0' | { xargs -0 whatis 2>/dev/null || true; } |
			awk '/ - / { gsub(/\t/, " "); print "W\t" $0 }'
		return 0
	fi
	LC_ALL=C awk '
		NR == FNR { want[$0] = 1; next }
		{
			gsub(/\t/, " ")
			pos = index($0, " - ")
			if (!pos) next
			n = split(substr($0, 1, pos - 1), parts, ",")
			for (i = 1; i <= n; i++) {
				entry = parts[i]
				gsub(/^[[:space:]]+|[[:space:]]+$/, "", entry)
				if (entry ~ /^[^[:space:](]+\([^)]*\)$/) {
					sub(/\([^)]*\)$/, "", entry)
					if (entry in want) {
						if (!seen[$0]++) print "W\t" $0
						next
					}
				}
			}
		}
	' "$WORK/whatis.names" "$WORK/whatis.index"
}

# Emit launchd Mach-service registrations only for executables already in the inventory. This is
# candidate identification: it reads plist metadata and static listener strings, but never looks
# up a Mach service or opens an XPC connection.
emit_xpc_registrations() {
	local paths_file=$1 plist services program label context markers
	for plist in \
		/System/Library/LaunchAgents/*.plist \
		/System/Library/LaunchDaemons/*.plist \
		/Library/LaunchAgents/*.plist \
		/Library/LaunchDaemons/*.plist; do
		[ -f "$plist" ] || continue
		services=$(/usr/bin/plutil -extract MachServices json -o - "$plist" 2>/dev/null) || continue
		[ "$services" != "{}" ] || continue
		program=$(/usr/bin/plutil -extract Program raw -o - "$plist" 2>/dev/null ||
			/usr/bin/plutil -extract ProgramArguments.0 raw -o - "$plist" 2>/dev/null) || continue
		/usr/bin/grep -Fqx "$program" "$paths_file" || continue
		label=$(/usr/bin/plutil -extract Label raw -o - "$plist" 2>/dev/null) || continue
		case "$plist" in
		*LaunchDaemons*) context=system ;;
		*) context=user ;;
		esac
		markers=$(LC_ALL=C /usr/bin/grep -aoE \
			'NSXPCListener|shouldAcceptNewConnection|xpc_main|xpc_connection_create_mach_service|xpc_connection_set_event_handler' \
			"$program" 2>/dev/null | /usr/bin/sort -u || true)
		printf 'X\t%s\t%s\t%s\t%s\t%s\t%s\n' \
			"$program" "$label" "$context" "$plist" \
			"$(printf '%s' "$services" | b64)" "$(printf '%s' "$markers" | b64)"
	done
}

probe_file() {
	local path=$1 link="" magic="" is_script=0 info ent
	# find listed it a moment ago; skip it if it has since gone.
	if [ ! -e "$path" ] && [ ! -L "$path" ]; then return; fi
	if [ -L "$path" ]; then link=$(readlink "$path"); fi
	if [ -r "$path" ]; then
		IFS= read -r -n 2 magic 2>/dev/null <"$path" || true
	fi
	if [ "$magic" = "#!" ]; then is_script=1; fi
	ent=$(codesign -dv --verbose=2 --entitlements - --xml "$path" 2>"$WORK/codesign.err" | b64) || true
	info=$(b64 <"$WORK/codesign.err")
	printf 'F\t%s\t%s\t%s\t%s\t%s\n' "$path" "$link" "$is_script" "$info" "$ent"
	if [ "$is_script" = 0 ] && [ -r "$path" ]; then emit_evidence "$path"; fi
}

main() {
	WORK=$(mktemp -d)
	trap 'rm -f "$WORK/paths" "$WORK/path_dirs" "$WORK/symbols" "$WORK/codesign.err" "$WORK/whatis" "$WORK/whatis.names" "$WORK/whatis.index" "$WORK/tcc.err"; rmdir "$WORK"' EXIT
	# A sentinel keeps the symbols file non-empty, so awk's NR == FNR test always means "first file".
	{
		echo __lolbins_none__
		printf '%s\n' "$LOLBINS_SYMBOLS"
	} >"$WORK/symbols"
	list_path_dirs >"$WORK/path_dirs"

	collect_facts
	emit_fact path_dirs "$(paste -sd : "$WORK/path_dirs")"
	collect_tcc
	list_candidates | sort -u >"$WORK/paths"
	# whatis is the slowest step, so it runs while the per-file loop below does.
	emit_summaries "$WORK/paths" >"$WORK/whatis" &
	local summaries_pid=$!
	emit_stats "$WORK/paths"
	emit_hashes "$WORK/paths"
	local path
	while IFS= read -r path; do
		probe_file "$path"
	done <"$WORK/paths"
	emit_xpc_registrations "$WORK/paths"
	wait "$summaries_pid"
	cat "$WORK/whatis"
	printf 'E\tok\n'
}

main
