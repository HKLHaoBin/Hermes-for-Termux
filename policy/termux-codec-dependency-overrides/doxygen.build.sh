TERMUX_PKG_HOMEPAGE=http://www.doxygen.org
TERMUX_PKG_DESCRIPTION="A documentation system for C++, C, Java, IDL and PHP"
TERMUX_PKG_LICENSE="GPL-2.0"
TERMUX_PKG_MAINTAINER="@termux"
TERMUX_PKG_VERSION="1.19.0"
# Pin the official release asset; the GitHub tag archive is mutable.
TERMUX_PKG_SRCURL="https://github.com/doxygen/doxygen/releases/download/Release_1_19_0/doxygen-1.19.0.src.tar.gz"
TERMUX_PKG_SHA256=cc251f5cb22e567494d4438d4974fed676b89233bcbd1bcedc75fd5aff2a7f21
TERMUX_PKG_DEPENDS="fmt, libc++, libiconv, libspdlog, libsqlite"
TERMUX_PKG_EXTRA_CONFIGURE_ARGS="
-DBISON_EXECUTABLE=$(command -v bison)
-DCMAKE_BUILD_TYPE=Release
-DFLEX_EXECUTABLE=$(command -v flex)
-DPYTHON_EXECUTABLE=$(command -v python3)
-Dbuild_parse=yes
-Dbuild_xmlparser=yes
-Duse_sys_fmt=ON
-Duse_sys_spdlog=ON
-Duse_sys_sqlite3=ON
"

termux_step_post_make_install() {
	mkdir -p "$TERMUX_PREFIX"/share/man/man1
	cp "$TERMUX_PKG_SRCDIR"/doc/doxygen.1 "$TERMUX_PREFIX"/share/man/man1
}
