#
# OpenWrt package for the Localport agent and the no-PAM localport-session.
# Built per package architecture with the OpenWrt SDK by
# packaging/openwrt/sdk.sh, which fills in @VERSION@ and @HASH@ from the
# source tarball it makes of the checked-out tree. Follows the layout of the
# golang feed's Go packages in openwrt/packages.
#
# No init scripts: `localport up` writes the procd scripts for both
# services. The package creates the system users and same-name groups
# localport (the agent) and localport-session (sessions of session_account
# devices), and the group localport-status (status readers) (USERID).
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
PKG_BUILD_DEPENDS:=golang1.27/host
PKG_BUILD_PARALLEL:=1
PKG_BUILD_FLAGS:=no-mips16

GO_PKG:=github.com/localport/agent
GO_PKG_BUILD_PKG:=$(GO_PKG)/cmd/localport $(GO_PKG)/cmd/localport-session
GO_PKG_LDFLAGS_X:=main.version=v$(PKG_VERSION)

include $(INCLUDE_DIR)/package.mk
include $(TOPDIR)/feeds/packages/lang/golang/golang-package.mk

define Package/localport
  SECTION:=net
  CATEGORY:=Network
  TITLE:=Localport agent: secure tunnels and remote access
  URL:=https://localport.io
  DEPENDS:=$(GO_ARCH_DEPENDS) +ca-bundle
  # The package's install script creates the accounts with OpenWrt's default
  # home and shell (/var/run/<name>, /bin/false); the Linux packages use
  # /nonexistent and nologin (packaging/nfpm/sysusers.conf). An entry with no
  # user part creates only the group.
  USERID:=localport:localport localport-session:localport-session :localport-status
endef

define Package/localport/description
  Publishes services over secure HTTP, TCP and TLS tunnels, and gives
  identity-based remote access to devices in a Localport fleet. Ships the
  agent and localport-session built without PAM.
endef

define Package/localport/install
	$(INSTALL_DIR) $(1)/usr/bin
	$(INSTALL_BIN) $(GO_PKG_BUILD_BIN_DIR)/localport $(1)/usr/bin/
	$(INSTALL_BIN) $(GO_PKG_BUILD_BIN_DIR)/localport-session $(1)/usr/bin/
endef

# default_postinst runs this after the accounts exist. On an apk upgrade
# (PKG_UPGRADE=1) on a running system, not in an image build (IPKG_INSTROOT
# set), it rewrites the device service for the new binaries and restarts only
# what was running; its failure fails the install.
define Package/localport/postinst
#!/bin/sh
[ -z "$${IPKG_INSTROOT}" ] || exit 0
[ "$${PKG_UPGRADE}" = 1 ] || exit 0
[ -x /usr/bin/localport ] || exit 0
/usr/bin/localport service upgrade
endef

# Before removal on a running system the device service is stopped and
# removed, so no procd script runs a deleted binary; the device identity
# stays. An upgrade does nothing here.
define Package/localport/prerm
#!/bin/sh
[ -z "$${IPKG_INSTROOT}" ] || exit 0
[ "$${PKG_UPGRADE}" = 1 ] && exit 0
[ -x /usr/bin/localport ] || exit 0
/usr/bin/localport service uninstall
endef

$(eval $(call BuildPackage,localport))
