// SPDX-License-Identifier: GPL-2.0-only

#include <asm/bootparam.h>
#include <uapi/linux/irrevia.h>

#include "efistub.h"
#include "x86-stub.h"

#define EFI_ADAPTER_INFORMATION_PROTOCOL_GUID \
	EFI_GUID(0xe5dd1403, 0xd622, 0xc24e, 0x84, 0x88, 0xc7, 0x1b, 0x17, 0xf5, 0xe8, 0x02)
#define EFI_ADAPTER_INFO_PLATFORM_SECURITY_GUID \
	EFI_GUID(0x6be272c7, 0x1320, 0x4ccd, 0x90, 0x17, 0xd4, 0x61, 0x2c, 0x01, 0x2b, 0x25)

/* HSTI 1.1a platform-security version and publisher roles. */
#define HSTI_PLATFORM_SECURITY_VERSION	3
#define HSTI_ROLE_REFERENCE		1
#define HSTI_ROLE_ODM			4

union efi_adapter_info {
	struct {
		efi_status_t (__efiapi * get_information)(union efi_adapter_info *, efi_guid_t *,
							 void **, unsigned long *);
	};
	struct {
		u32 get_information;
	} mixed_mode;
};

struct hsti_report {
	u32 version;
	u32 role;
	efi_char16_t implementation_id[256];
	u32 feature_bytes;
	u8 features[];
} __packed;

static u8 hsti_status(void)
{
	static efi_guid_t protocol = EFI_ADAPTER_INFORMATION_PROTOCOL_GUID;
	static efi_guid_t platform = EFI_ADAPTER_INFO_PLATFORM_SECURITY_GUID;

	efi_handle_t *handles __free(efi_pool) = NULL;
	u8 *summary __free(efi_pool) = NULL;
	unsigned long count, feature_bytes = 0, i;
	bool has_requirements = false;
	efi_handle_t handle;
	efi_status_t status;

	status = efi_bs_call(locate_handle_buffer, EFI_LOCATE_BY_PROTOCOL,
			     &protocol, NULL, &count, &handles);
	if (status != EFI_SUCCESS || !handles)
		return IRREVIA_HSTI_UNSUPPORTED;

	for_each_efi_handle(handle, handles, count) {
		struct hsti_report *report __free(efi_pool) = NULL;
		union efi_adapter_info *adapter = NULL;
		unsigned long size, n;
		const u8 *implemented, *verified;

		status = efi_bs_call(handle_protocol, handle, &protocol, (void **)&adapter);
		if (status != EFI_SUCCESS || !adapter)
			return IRREVIA_HSTI_UNSUPPORTED;
		status = efi_call_proto(adapter, get_information, &platform,
					(void **)&report, &size);
		if (status == EFI_UNSUPPORTED || status == EFI_NOT_FOUND)
			continue;
		if (status != EFI_SUCCESS)
			return IRREVIA_HSTI_UNSUPPORTED;
		if (!report || size < sizeof(*report) + sizeof(efi_char16_t))
			return IRREVIA_HSTI_FAILED;
		if (report->version != HSTI_PLATFORM_SECURITY_VERSION)
			return IRREVIA_HSTI_UNSUPPORTED;
		if (report->role < HSTI_ROLE_REFERENCE || report->role > HSTI_ROLE_ODM)
			return IRREVIA_HSTI_FAILED;

		n = report->feature_bytes;
		if (n > (size - sizeof(*report) - sizeof(efi_char16_t)) / 3)
			return IRREVIA_HSTI_FAILED;
		if (!n)
			continue;
		if (!summary) {
			status = efi_bs_call(allocate_pool, EFI_LOADER_DATA, 2 * n,
					     (void **)&summary);
			if (status != EFI_SUCCESS)
				return IRREVIA_HSTI_UNSUPPORTED;
			feature_bytes = n;
			memset(summary, 0, 2 * n);
		} else if (n != feature_bytes) {
			return IRREVIA_HSTI_FAILED;
		}

		implemented = report->features + n;
		verified = implemented + n;
		for (i = 0; i < n; i++) {
			summary[i] |= implemented[i];
			if (report->role == HSTI_ROLE_REFERENCE)
				summary[i] |= report->features[i];
			summary[n + i] |= implemented[i] & verified[i];
		}
	}

	for (i = 0; i < feature_bytes; i++) {
		if (summary[i] & ~summary[feature_bytes + i])
			return IRREVIA_HSTI_FAILED;
		has_requirements |= summary[i] != 0;
	}
	return has_requirements ? IRREVIA_HSTI_PASSED : IRREVIA_HSTI_UNSUPPORTED;
}

void efi_setup_hsti(struct boot_params *boot_params)
{
	struct setup_data *record;
	u8 result = hsti_status();

	if (result == IRREVIA_HSTI_UNSUPPORTED)
		return;
	if (efi_bs_call(allocate_pool, EFI_LOADER_DATA, sizeof(*record) + sizeof(result),
			(void **)&record) != EFI_SUCCESS)
		return;

	record->next = boot_params->hdr.setup_data;
	record->type = SETUP_HSTI_STATUS;
	record->len = sizeof(result);
	record->data[0] = result;
	boot_params->hdr.setup_data = (unsigned long)record;
}
