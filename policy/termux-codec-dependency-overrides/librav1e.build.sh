TERMUX_PKG_HOMEPAGE=https://github.com/xiph/rav1e/
TERMUX_PKG_DESCRIPTION="An AV1 encoder library focused on speed and safety"
TERMUX_PKG_LICENSE="BSD 2-Clause"
TERMUX_PKG_MAINTAINER="@termux"
TERMUX_PKG_VERSION="0.8.1"
TERMUX_PKG_SRCURL="https://github.com/xiph/rav1e/archive/refs/tags/v${TERMUX_PKG_VERSION}.tar.gz"
TERMUX_PKG_SHA256=06d1523955fb6ed9cf9992eace772121067cca7e8926988a1ee16492febbe01e
TERMUX_PKG_AUTO_UPDATE=true
TERMUX_PKG_BUILD_IN_SRC=true

termux_step_post_get_source() {
	# Do not forget to bump revision of reverse dependencies and rebuild them
	# after SOVERSION is changed.
	local _SOVERSION=0

	local v=$(echo ${TERMUX_PKG_VERSION#*:} | cut -d . -f 1)
	if [ "${v}" != "${_SOVERSION}" ]; then
		termux_error_exit "SOVERSION guard check failed."
	fi
}

termux_step_pre_configure() {
	# The sealed builder is a host-mode Termux build, but its installed Rust
	# and cargo-c are native Android packages.  Use the on-device branch only
	# while locating those installed tools; keep host-mode semantics for the
	# actual cross build.
	local hermes_original_on_device="$TERMUX_ON_DEVICE_BUILD"
	local hermes_original_package_manager="${TERMUX_APP_PACKAGE_MANAGER-}"
	export TERMUX_ON_DEVICE_BUILD=true
	export TERMUX_APP_PACKAGE_MANAGER=apt
	termux_setup_rust
	termux_setup_cargo_c
	export TERMUX_ON_DEVICE_BUILD="$hermes_original_on_device"
	if [[ -n "$hermes_original_package_manager" ]]; then
		export TERMUX_APP_PACKAGE_MANAGER="$hermes_original_package_manager"
	else
		unset TERMUX_APP_PACKAGE_MANAGER
	fi

	local hermes_unwind_archive="$($CC -print-file-name=libunwind.a)"
	if [[ "$hermes_unwind_archive" == "libunwind.a" || ! -f "$hermes_unwind_archive" ]]; then
		termux_error_exit "NDK libunwind.a not found: $hermes_unwind_archive"
	fi
	local env_host=$(printf '%s' "$CARGO_TARGET_NAME" | tr '[:lower:]-' '[:upper:]_')
	export CARGO_TARGET_${env_host}_RUSTFLAGS+=" -C link-arg=$hermes_unwind_archive"
	export RUSTFLAGS="${RUSTFLAGS-} -C link-arg=$hermes_unwind_archive"
	local hermes_linker="$TMPDIR/hermes-rav1e-linker"
	cat > "$hermes_linker" <<EOF
#!/bin/sh
exec "$CC" "\$@" -Wl,"$hermes_unwind_archive"
EOF
	chmod 755 "$hermes_linker"
	export CARGO_TARGET_${env_host}_LINKER="$hermes_linker"

	export CARGO_BUILD_TARGET=$CARGO_TARGET_NAME

	# clash with rust host build
	unset CFLAGS

	cargo fetch \
		--target $CARGO_TARGET_NAME
}

termux_step_make_install() {
	cargo install \
		--jobs $TERMUX_PKG_MAKE_PROCESSES \
		--path . \
		--force \
		--locked \
		--no-track \
		--target $CARGO_TARGET_NAME \
		--root $TERMUX_PREFIX

	# `cargo cinstall` refuses to work with Android
	cargo cbuild \
		--release \
		--prefix $TERMUX_PREFIX \
		--jobs $TERMUX_PKG_MAKE_PROCESSES \
		--target $CARGO_TARGET_NAME

	cd target/$CARGO_TARGET_NAME/release/
	install -Dm644 -t $TERMUX_PREFIX/include/rav1e/ rav1e.h
	install -Dm644 -t $TERMUX_PREFIX/lib/pkgconfig/ rav1e.pc
	install -Dm644 -t $TERMUX_PREFIX/lib/ librav1e.a
	install -Dm644 librav1e.so $TERMUX_PREFIX/lib/librav1e.so.$TERMUX_PKG_VERSION
	ln -fs librav1e.so.$TERMUX_PKG_VERSION \
		$TERMUX_PREFIX/lib/librav1e.so.${TERMUX_PKG_VERSION%%.*}
	ln -fs librav1e.so.$TERMUX_PKG_VERSION $TERMUX_PREFIX/lib/librav1e.so
}
