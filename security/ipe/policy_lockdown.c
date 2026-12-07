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

const struct ipe_policy *__init ipe_seal_boot_policy(const struct ipe_policy *policy)
{
	struct ipe_policy_image *image;
	size_t size = policy_image_size(policy);
	int ret;

	if (size > SIZE_MAX - (PAGE_SIZE - 1) ||
	    (PAGE_ALIGN(size) >> PAGE_SHIFT) > INT_MAX)
		return ERR_PTR(-E2BIG);
	size = PAGE_ALIGN(size);
	image = vzalloc_nousercopy(size);
	if (!image)
		return ERR_PTR(-ENOMEM);
	copy_policy_image(image, policy);

	ret = vmalloc_seal_nousercopy(image);
	if (ret == -EACCES)
		panic("IPE lockdown: policy mapping or direct-map alias is unprotected");
	if (ret)
		panic("IPE lockdown: failed to write-protect policy pages (%d)", ret);

	return &image->policy;
}

void ipe_check_boot_policy_sealed(void)
{
	unsigned long pointer = (unsigned long)&ipe_active_policy;
	unsigned long alias = (unsigned long)lm_alias(&ipe_active_policy);
	bool sealed;

	sealed = rcu_access_pointer(ipe_active_policy) &&
		 kernel_mapping_readonly(pointer) && kernel_mapping_readonly(alias);
#ifdef CONFIG_X86_64
	sealed = sealed && kernel_set_to_readonly;
#endif
	if (!sealed)
		panic("IPE lockdown: active boot policy pointer is unprotected");
}
