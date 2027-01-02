TERMUX_PKG_HOMEPAGE=https://www.theora.org/
TERMUX_PKG_DESCRIPTION="An open video codec developed by the Xiph.org"
TERMUX_PKG_LICENSE="BSD"
TERMUX_PKG_MAINTAINER="@termux"
TERMUX_PKG_VERSION=1.2.0
TERMUX_PKG_REVISION=1
TERMUX_PKG_SRCURL="https://downloads.xiph.org/releases/theora/libtheora-${TERMUX_PKG_VERSION}.tar.gz"
TERMUX_PKG_SHA256=279327339903b544c28a92aeada7d0dcfd0397b59c2f368cc698ac56f515906e
TERMUX_PKG_DEPENDS="libogg, libvorbis"
TERMUX_PKG_EXTRA_CONFIGURE_ARGS="--disable-examples --disable-doc"

termux_step_pre_configure() {
	# The pinned source archive carries pre-generated Doxygen HTML/LaTeX trees.
	# --disable-doc prevents regeneration but does not stop libtheora's
	# install-data-local rule from copying those trees if they remain present.
	rm -rf -- "$TERMUX_PKG_SRCDIR/doc/libtheora/html"
	rm -rf -- "$TERMUX_PKG_SRCDIR/doc/libtheora/latex"
}
