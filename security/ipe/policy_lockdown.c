// SPDX-License-Identifier: GPL-2.0

#include <linux/init.h>
#include <linux/mm.h>
#include <linux/overflow.h>
#include <linux/panic.h>
#include <linux/security.h>
#include <linux/set_memory.h>
#include <linux/vmalloc.h>
#include <asm/pgtable.h>

#include "digest.h"
#include "eval.h"
#include "policy.h"

struct ipe_policy_image {
	struct ipe_policy policy;
	struct ipe_parsed_policy parsed;
};

#define IPE_POLICY_ALIGN __alignof__(struct ipe_policy_image)

static size_t __init policy_space(size_t used, size_t length)
{
	size_t aligned = size_add(length, IPE_POLICY_ALIGN - 1);

	return size_add(used, round_down(aligned, IPE_POLICY_ALIGN));
}

static size_t __init policy_image_size(const struct ipe_policy *policy)
{
	const struct ipe_parsed_policy *parsed = policy->parsed;
	const struct ipe_rule *rule;
	const struct ipe_prop *prop;
	size_t bytes = sizeof(struct ipe_policy_image);
	int op;

	bytes = policy_space(bytes, policy->textlen + 1);
	bytes = policy_space(bytes, strlen(parsed->name) + 1);
	for (op = 0; op < __IPE_OP_MAX; op++) {
		list_for_each_entry(rule, &parsed->rules[op].rules, next) {
			bytes = policy_space(bytes, sizeof(*rule));
			list_for_each_entry(prop, &rule->props, next) {
				const struct digest_info *digest = prop->value;

				bytes = policy_space(bytes, sizeof(*prop));
				if (!digest)
					continue;
				bytes = policy_space(bytes, sizeof(*digest));
				bytes = policy_space(bytes, strlen(digest->alg) + 1);
				bytes = policy_space(bytes, digest->digest_len);
			}
		}
	}
	return bytes;
}

static void *__init copy_policy_data(u8 **next, const void *data, size_t length)
{
	void *copy = *next;

	*next += ALIGN(length, IPE_POLICY_ALIGN);
	return memcpy(copy, data, length);
}

static void __init copy_policy_image(struct ipe_policy_image *image,
				     const struct ipe_policy *policy)
{
	const struct ipe_parsed_policy *parsed = policy->parsed;
	const struct ipe_rule *rule;
	const struct ipe_prop *prop;
	u8 *next = (u8 *)(image + 1);
	int op;

	image->policy.text = copy_policy_data(&next, policy->text, policy->textlen + 1);
	image->policy.textlen = policy->textlen;
	image->policy.parsed = &image->parsed;
	image->parsed = *parsed;
	image->parsed.name = copy_policy_data(&next, parsed->name,
					    strlen(parsed->name) + 1);

	for (op = 0; op < __IPE_OP_MAX; op++) {
		struct list_head *rules = &image->parsed.rules[op].rules;

		INIT_LIST_HEAD(rules);
		list_for_each_entry(rule, &parsed->rules[op].rules, next) {
			struct ipe_rule *rule_copy = copy_policy_data(&next, rule, sizeof(*rule));

			INIT_LIST_HEAD(&rule_copy->props);
			list_add_tail(&rule_copy->next, rules);
			list_for_each_entry(prop, &rule->props, next) {
				const struct digest_info *digest = prop->value;
				struct ipe_prop *prop_copy;
				struct digest_info *digest_copy;

				prop_copy = copy_policy_data(&next, prop, sizeof(*prop));
				list_add_tail(&prop_copy->next, &rule_copy->props);
				if (!digest)
					continue;

				digest_copy = copy_policy_data(&next, digest, sizeof(*digest));
				digest_copy->alg = copy_policy_data(&next, digest->alg,
								   strlen(digest->alg) + 1);
				digest_copy->digest = copy_policy_data(&next, digest->digest,
								      digest->digest_len);
				prop_copy->value = digest_copy;
			}
		}
	}
}

#ifdef CONFIG_X86_64
static bool ipe_mapping_readonly(unsigned long addr)
{
	unsigned int level;
	pte_t *pte = lookup_address(addr, &level);

	return pte &&
	       (pte_val(READ_ONCE(*pte)) & (_PAGE_PRESENT | _PAGE_RW)) == _PAGE_PRESENT;
}
#elif defined(CONFIG_ARM64)
static bool ipe_arm64_entry_readonly(u64 entry)
{
	u64 mask = PTE_VALID | PTE_RDONLY | PTE_WRITE;

	return (entry & mask) == (PTE_VALID | PTE_RDONLY);
}

static bool ipe_mapping_readonly(unsigned long addr)
{
	pgd_t *pgd = pgd_offset_k(addr);
	p4d_t *p4d;
	pud_t *pud;
	pmd_t *pmd;
	pud_t pud_entry;
	pmd_t pmd_entry;

	if (!pgd_present(READ_ONCE(*pgd)) || pgd_bad(READ_ONCE(*pgd)))
		return false;
	p4d = p4d_offset(pgd, addr);
	if (!p4d_present(READ_ONCE(*p4d)) || p4d_bad(READ_ONCE(*p4d)))
		return false;
	pud = pud_offset(p4d, addr);
	pud_entry = READ_ONCE(*pud);
	if (!pud_present(pud_entry))
		return false;
	if (pud_leaf(pud_entry))
		return ipe_arm64_entry_readonly(pud_val(pud_entry));
	if (pud_bad(pud_entry))
		return false;
	pmd = pmd_offset(pud, addr);
	pmd_entry = READ_ONCE(*pmd);
	if (!pmd_present(pmd_entry))
		return false;
	if (pmd_leaf(pmd_entry))
		return ipe_arm64_entry_readonly(pmd_val(pmd_entry));
	if (pmd_bad(pmd_entry))
		return false;

	return ipe_arm64_entry_readonly(pte_val(ptep_get(pte_offset_kernel(pmd, addr))));
}
#endif

const struct ipe_policy *__init ipe_seal_boot_policy(const struct ipe_policy *policy)
{
	struct ipe_policy_image *image;
	size_t size = policy_image_size(policy);
	unsigned long addr, end;
	int ret;

	if (size > SIZE_MAX - (PAGE_SIZE - 1) ||
	    (PAGE_ALIGN(size) >> PAGE_SHIFT) > INT_MAX)
		return ERR_PTR(-E2BIG);
	size = PAGE_ALIGN(size);
	image = vzalloc_nousercopy(size);
	if (!image)
		return ERR_PTR(-ENOMEM);
	copy_policy_image(image, policy);

	addr = (unsigned long)kasan_reset_tag(image);
	end = addr + size;
	/* The native implementation must also protect the direct-map aliases. */
	ret = set_memory_ro(addr, size >> PAGE_SHIFT);
	if (ret)
		panic("IPE lockdown: failed to write-protect policy pages (%d)", ret);

	for (; addr < end; addr += PAGE_SIZE) {
		struct page *page = vmalloc_to_page((void *)addr);

		if (!page || !ipe_mapping_readonly(addr) ||
		    !ipe_mapping_readonly((unsigned long)page_address(page)))
			panic("IPE lockdown: policy mapping or direct-map alias is unprotected");
	}
	return &image->policy;
}

void ipe_check_boot_policy_sealed(void)
{
	unsigned long pointer = (unsigned long)&ipe_active_policy;
	unsigned long alias = (unsigned long)lm_alias(&ipe_active_policy);
	bool sealed;

	sealed = rcu_access_pointer(ipe_active_policy) &&
		 ipe_mapping_readonly(pointer) && ipe_mapping_readonly(alias);
#ifdef CONFIG_X86_64
	sealed = sealed && kernel_set_to_readonly;
#endif
	if (!sealed)
		panic("IPE lockdown: active boot policy pointer is unprotected");
}
