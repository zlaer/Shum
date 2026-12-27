include $(TOPDIR)/rules.mk

PKG_NAME:=shum
PKG_VERSION:=0.7.1
PKG_RELEASE:=1
PKG_LICENSE:=MIT
PKG_BUILD_DIR:=$(BUILD_DIR)/$(PKG_NAME)
PKG_INSTALL:=1
ifeq ($(ARCH),aarch64)
  RUST_TARGET:=aarch64-unknown-linux-musl
  RUST_ARCH:=aarch64
else ifeq ($(ARCH),x86_64)
  RUST_TARGET:=x86_64-unknown-linux-musl
  RUST_ARCH:=x86_64
else ifeq ($(ARCH_PACKAGES),arm_cortex-a7_neon-vfpv4)
  RUST_TARGET:=armv7-unknown-linux-musleabihf
  RUST_ARCH:=armv7
endif
PROJECT_ROOT:=$(abspath $(CURDIR)/../..)

include $(INCLUDE_DIR)/package.mk

define Package/shum
  SECTION:=net
  CATEGORY:=Network
  TITLE:=Shum DPI and Telegram network service
  DEPENDS:=+nftables +kmod-nft-queue +kmod-nft-nat
endef

define Package/shum/description
Rust daemon and LuCI support for zapret2 strategies and transparent Telegram routing.
endef

define Build/Prepare
	@test -n "$(RUST_TARGET)" && test -f "$(PROJECT_ROOT)/dist/$(RUST_ARCH)/nfqws2" || { echo "Missing Shum target or native assets for $(ARCH_PACKAGES)"; exit 1; }
	$(INSTALL_DIR) $(PKG_BUILD_DIR) $(PKG_BUILD_DIR)/dist
	$(CP) $(PROJECT_ROOT)/VERSION $(PROJECT_ROOT)/Cargo.toml $(PROJECT_ROOT)/Cargo.lock $(PKG_BUILD_DIR)/
	$(CP) $(PROJECT_ROOT)/crates $(PROJECT_ROOT)/vendor $(PROJECT_ROOT)/lua $(PKG_BUILD_DIR)/
	$(CP) $(PROJECT_ROOT)/dist/$(RUST_ARCH) $(PKG_BUILD_DIR)/dist/
endef

define Build/Compile
	cd $(PKG_BUILD_DIR) && cargo build --release --locked --target $(RUST_TARGET) -p shumd --bin shumd
endef

define Package/shum/install
	$(INSTALL_DIR) $(1)/usr/bin $(1)/etc/config $(1)/etc/init.d $(1)/etc/hotplug.d/firewall $(1)/usr/share/shum
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/target/$(RUST_TARGET)/release/shumd $(1)/usr/bin/shumd
	printf '#!/bin/sh\nexec /usr/bin/shumd ctl "$$@"\n' > $(1)/usr/bin/shumctl
	chmod 0755 $(1)/usr/bin/shumctl
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/dist/$(RUST_ARCH)/nfqws2 $(1)/usr/bin/nfqws2
	$(INSTALL_BIN) ./files/shum-update $(1)/usr/bin/shum-update
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/VERSION $(1)/usr/share/shum/VERSION
	$(INSTALL_CONF) ./files/shum.config $(1)/etc/config/shum
	$(INSTALL_BIN) ./files/shum.init $(1)/etc/init.d/shum
	$(INSTALL_BIN) ./files/90-shum $(1)/etc/hotplug.d/firewall/90-shum
	$(CP) $(PKG_BUILD_DIR)/dist/$(RUST_ARCH)/lua $(1)/usr/share/shum/
	$(CP) $(PKG_BUILD_DIR)/dist/$(RUST_ARCH)/bin $(1)/usr/share/shum/
endef

$(eval $(call BuildPackage,shum))
