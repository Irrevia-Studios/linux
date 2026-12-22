# SPDX-License-Identifier: GPL-2.0
# Copyright (C) 2026 Irrevia Studios

obj-$(CONFIG_SECURITY_IRREVIA_APP_PERMISSIONS) += app_permissions.o manifest.o manifest_data.o
obj-$(CONFIG_SECURITY_IRREVIA_HOST_INTEGRITY) += host_integrity.o
obj-$(CONFIG_SECURITY_IRREVIA_HOST_DATA_INTEGRITY) += host_data.o
obj-$(CONFIG_SECURITY_IRREVIA_PERMISSIONS_BROKER) += permissions_broker.o
obj-$(CONFIG_SECURITY_IRREVIA_APP_GRANTS) += permissions_grants.o
obj-$(CONFIG_SECURITY_IRREVIA_PROCESS_INTEGRITY) += process_integrity.o
obj-$(CONFIG_SECURITY_IRREVIA_SCOPED_STORAGE) += permissions_storage.o
obj-$(CONFIG_SECURITY_IRREVIA_BOOT_INTEGRITY) += boot_integrity.o
obj-$(CONFIG_SECURITY_IRREVIA_TEP) += trusted_paths.o
obj-$(CONFIG_SECURITY_IRREVIA_VERIFIED_ROOT) += verified_root.o root_ticket_data.o

$(obj)/manifest_data.o: $(CONFIG_IRREVIA_EXEC_MANIFEST) $(CONFIG_IRREVIA_EXEC_MANIFEST_SIGNATURE)
$(obj)/root_ticket_data.o: $(CONFIG_IRREVIA_ROOT_TICKET_CERTIFICATE)
