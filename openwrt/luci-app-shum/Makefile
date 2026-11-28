include $(TOPDIR)/rules.mk

LUCI_TITLE:=Shum Network Control Panel
LUCI_DEPENDS:=+shum +luci-base +rpcd-mod-ucode +ucode
LUCI_PKGARCH:=all

include ../../luci.mk

define Package/luci-app-shum/install
	$(INSTALL_DIR) $(1)/www/luci-static/resources/view/shum
	$(INSTALL_DATA) ./htdocs/luci-static/resources/view/shum/*.js $(1)/www/luci-static/resources/view/shum/
	$(INSTALL_DIR) $(1)/usr/share/luci/menu.d $(1)/usr/share/rpcd/acl.d $(1)/usr/libexec/rpcd
	$(INSTALL_DATA) ./root/usr/share/luci/menu.d/luci-app-shum.json $(1)/usr/share/luci/menu.d/
	$(INSTALL_DATA) ./root/usr/share/rpcd/acl.d/luci-app-shum.json $(1)/usr/share/rpcd/acl.d/
	$(INSTALL_BIN) ./root/usr/libexec/rpcd/luci.shum $(1)/usr/libexec/rpcd/luci.shum
endef

$(eval $(call BuildPackage,luci-app-shum))
