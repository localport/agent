#
# The localport package. packaging/openwrt/sdk.sh builds it with the OpenWrt SDK
# and fills in @VERSION@ and @HASH@. `localport up` writes the procd scripts, so
# the package has none.
#

include $(TOPDIR)/rules.mk

PKG_NAME:=localport
PKG_VERSION:=@VERSION@
PKG_RELEASE:=1

PKG_SOURCE:=$(PKG_NAME)-$(PKG_VERSION).tar.gz
PKG_SOURCE_URL:=https://codeload.github.com/localport/agent/tar.gz/v$(PKG_VERSION)?
PKG_HASH:=@HASH@

PKG_MAINTAINER:=Localport <support@localport.io>
PKG_LICENSE:=Apache-2.0
PKG_LICENSE_FILES:=LICENSE

PKG_BUILD_DIR:=$(BUILD_DIR)/agent-$(PKG_VERSION)
# libpam for its headers only: localport loads the library at run time, so it is
# no run-time dependency.
PKG_BUILD_DEPENDS:=golang1.27/host libpam
PKG_BUILD_PARALLEL:=1
PKG_BUILD_FLAGS:=no-mips16
# The golang feed skips PIE on mips and mipsle, where Go does not support it.
PKG_ASLR_PIE_REGULAR:=1

GO_PKG:=github.com/localport/agent
GO_PKG_BUILD_PKG:=$(GO_PKG)/cmd/localport
GO_PKG_LDFLAGS_X:=main.version=v$(PKG_VERSION)
# netgo keeps NSS out of the network-facing agent.
GO_PKG_TAGS:=pam,netgo

include $(INCLUDE_DIR)/package.mk
include $(TOPDIR)/feeds/packages/lang/golang/golang-package.mk

# The hardening of packaging/build/build.sh that the SDK does not set itself.
TARGET_CFLAGS += -Wformat=2 -Werror=format-security -fstack-clash-protection -fstrict-flex-arrays=3 -ftrivial-auto-var-init=zero
TARGET_LDFLAGS += -Wl,-z,noexecstack -Wl,-z,relro -Wl,-z,now -Wl,--as-needed -Wl,--no-copy-dt-needed-entries

define Package/localport
  SECTION:=net
  CATEGORY:=Network
  TITLE:=Localport agent: secure tunnels and remote access
  URL:=https://localport.io
  DEPENDS:=$(GO_ARCH_DEPENDS) +ca-bundle
  # The accounts of packaging/nfpm/sysusers.conf, with OpenWrt's default home and
  # shell. An entry without a user creates only the group.
  USERID:=localport:localport localport-session:localport-session :localport-status
endef

define Package/localport/description
  Publishes services over secure HTTP, TCP and TLS tunnels, and gives
  identity-based remote access to devices in a Localport fleet. Sessions
  use PAM where libpam is installed.
endef

define Package/localport/install
	$(INSTALL_DIR) $(1)/usr/bin
	$(INSTALL_BIN) $(GO_PKG_BUILD_BIN_DIR)/localport $(1)/usr/bin/
endef

# IPKG_INSTROOT is set in an image build, where no service runs. An upgrade
# restarts the running services.
define Package/localport/postinst
#!/bin/sh
[ -z "$${IPKG_INSTROOT}" ] || exit 0
[ "$${PKG_UPGRADE}" = 1 ] || exit 0
[ -x /usr/bin/localport ] || exit 0
/usr/bin/localport __package-hook upgrade
endef

# Removes the device service before its binary is deleted. The identity stays.
define Package/localport/prerm
#!/bin/sh
[ -z "$${IPKG_INSTROOT}" ] || exit 0
[ "$${PKG_UPGRADE}" = 1 ] && exit 0
[ -x /usr/bin/localport ] || exit 0
/usr/bin/localport service uninstall
endef

$(eval $(call BuildPackage,localport))
