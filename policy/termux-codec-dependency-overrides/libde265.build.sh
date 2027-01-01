TERMUX_PKG_HOMEPAGE=https://github.com/strukturag/libde265
TERMUX_PKG_DESCRIPTION="H.265/HEVC video stream decoder library"
TERMUX_PKG_LICENSE="LGPL-3.0, MIT"
TERMUX_PKG_LICENSE_FILE="COPYING"
TERMUX_PKG_MAINTAINER="@termux"
TERMUX_PKG_VERSION="1.1.3"
TERMUX_PKG_SRCURL="https://github.com/strukturag/libde265/releases/download/v$TERMUX_PKG_VERSION/libde265-$TERMUX_PKG_VERSION.tar.gz"
TERMUX_PKG_SHA256=554228bd17788c99a7e63b37ab5634722190e6e2bf60c1dcb01cef328e133905
TERMUX_PKG_AUTO_UPDATE=true
TERMUX_PKG_DEPENDS="libc++"

termux_step_post_get_source() {
	# Do not forget to bump revision of reverse dependencies and rebuild them
	# after SOVERSION is changed.
	local _SOVERSION=0

	local v
	v=$(sed -En 's/^set\(DE265_SOVERSION ([0-9]+)\)$/\1/p' CMakeLists.txt)
	if [[ "${v:-}" != "${_SOVERSION}" ]]; then
		termux_error_exit "SOVERSION guard check failed."
	fi
}

termux_step_post_make_install() {
	local hermes_libde265_real=
	local hermes_libde265_candidate
	for hermes_libde265_candidate in "$TERMUX_PREFIX"/lib/libde265.so.*; do
		if [ -f "$hermes_libde265_candidate" ] && [ ! -L "$hermes_libde265_candidate" ]; then
			if [ -n "$hermes_libde265_real" ]; then
				termux_error_exit "ambiguous libde265 shared library"
			fi
			hermes_libde265_real="$hermes_libde265_candidate"
		fi
	done
	if [ -z "$hermes_libde265_real" ]; then
		termux_error_exit "libde265 versioned shared library missing"
	fi
	rm -f "$TERMUX_PREFIX/lib/libde265.so" "$TERMUX_PREFIX/lib/libde265.so.0"
	mv "$hermes_libde265_real" "$TERMUX_PREFIX/lib/libde265.so"
}
