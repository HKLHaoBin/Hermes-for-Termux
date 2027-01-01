TERMUX_PKG_HOMEPAGE=https://aomedia.org/
TERMUX_PKG_DESCRIPTION="AV1 Video Codec Library"
TERMUX_PKG_LICENSE="BSD 2-Clause"
TERMUX_PKG_LICENSE_FILE="LICENSE, PATENTS"
TERMUX_PKG_MAINTAINER="@termux"
TERMUX_PKG_VERSION="3.15.1"
TERMUX_PKG_SRCURL=https://storage.googleapis.com/aom-releases/libaom-${TERMUX_PKG_VERSION}.tar.gz
TERMUX_PKG_SHA256=8ca0c52746174603500f0adb6f2a215d69c9ca2aab2acb3caa06fb791d8d01bf
TERMUX_PKG_AUTO_UPDATE=true
TERMUX_PKG_EXTRA_CONFIGURE_ARGS="
-DBUILD_SHARED_LIBS=ON
-DCMAKE_INSTALL_LIBDIR=$TERMUX__PREFIX__LIB_SUBDIR
-DCMAKE_INSTALL_INCLUDEDIR=$TERMUX__PREFIX__INCLUDE_SUBDIR
"

termux_step_pre_configure() {
	# Do not forget to bump revision of reverse dependencies and rebuild them
	# after SOVERSION is changed.
	local _SOVERSION=3

	local a
	for a in LT_CURRENT LT_AGE; do
		local _${a}=$(sed -En 's/^set\('"${a}"'\s+([0-9]+).*/\1/p' \
				CMakeLists.txt)
	done
	local v=$(( _LT_CURRENT - _LT_AGE ))
	if [ ! "${_LT_CURRENT}" ] || [ "${v}" != "${_SOVERSION}" ]; then
		termux_error_exit "SOVERSION guard check failed."
	fi
}

termux_step_post_make_install() {
	local hermes_libaom_real=
	local hermes_libaom_candidate
	for hermes_libaom_candidate in "$TERMUX_PREFIX"/lib/libaom.so.*; do
		if [ -f "$hermes_libaom_candidate" ] && [ ! -L "$hermes_libaom_candidate" ]; then
			if [ -n "$hermes_libaom_real" ]; then
				termux_error_exit "ambiguous libaom shared library"
			fi
			hermes_libaom_real="$hermes_libaom_candidate"
		fi
	done
	if [ -z "$hermes_libaom_real" ]; then
		termux_error_exit "libaom versioned shared library missing"
	fi
	rm -f "$TERMUX_PREFIX/lib/libaom.so" "$TERMUX_PREFIX/lib/libaom.so.3"
	mv "$hermes_libaom_real" "$TERMUX_PREFIX/lib/libaom.so"

	local hermes_libaom_config_dir="$TERMUX_PREFIX/lib/cmake/AOM"
	local hermes_libaom_basename="${hermes_libaom_real##*/}"
	local hermes_libaom_config_refs=
	if [ -d "$hermes_libaom_config_dir" ]; then
		hermes_libaom_config_refs=$(grep -rl -e "$hermes_libaom_real" -e "$hermes_libaom_basename" "$hermes_libaom_config_dir" || true)
		if [ -n "$hermes_libaom_config_refs" ]; then
			while IFS= read -r hermes_libaom_config; do
				sed -i \
					-e "s|$hermes_libaom_real|$TERMUX_PREFIX/lib/libaom.so|g" \
					-e "s|$hermes_libaom_basename|libaom.so|g" \
					"$hermes_libaom_config"
			done <<EOF
$hermes_libaom_config_refs
EOF
		fi
		if grep -R -q -e "$hermes_libaom_real" -e "$hermes_libaom_basename" "$hermes_libaom_config_dir"; then
			termux_error_exit "stale libaom CMake reference"
		fi
	fi
}
