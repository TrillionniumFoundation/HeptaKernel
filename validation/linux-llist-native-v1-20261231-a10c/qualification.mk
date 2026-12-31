# Independent local qualification; does not select the root default target.
LLIST_CAMPAIGN_BASE := $(abspath ..)
LLIST_CAMPAIGN_RUN := $(LLIST_CAMPAIGN_BASE)/campaign-r1
LLIST_COMPILER := /tmp/heptakernel-a10c-kernel-restore-local-r2/restored/profiles/kernel
LLIST_QUALIFICATION := /tmp/heptakernel-a10c-kernel-restore-local-r2/source
LLIST_PYTHON := /usr/bin/python3
.DEFAULT_GOAL := qualification
.PHONY: qualification correct dropped-tail-link inverted-empty
qualification: correct dropped-tail-link inverted-empty
correct:
	$(MAKE) -f tools/linux_llist_v1.mk HIA_LLIST_COMPILER_DIR=$(LLIST_COMPILER) HIA_LLIST_QUALIFICATION_ROOT=$(LLIST_QUALIFICATION) HIA_LLIST_ROOT=$(LLIST_CAMPAIGN_RUN)/correct check-linux-llist-v1-source build-linux-llist-v1 native-linux-llist-v1
dropped-tail-link:
	$(LLIST_PYTHON) -I -S -B tools/build_linux_llist_v1.py --compiler-dir $(LLIST_COMPILER) --qualification-root $(LLIST_QUALIFICATION) --source controls/dropped-tail-link.hepta --output $(LLIST_CAMPAIGN_RUN)/dropped-tail-link/build
	$(MAKE) -f tools/linux_llist_v1.mk HIA_LLIST_ROOT=$(LLIST_CAMPAIGN_RUN)/dropped-tail-link native-linux-llist-v1
inverted-empty:
	$(LLIST_PYTHON) -I -S -B tools/build_linux_llist_v1.py --compiler-dir $(LLIST_COMPILER) --qualification-root $(LLIST_QUALIFICATION) --source controls/inverted-empty.hepta --output $(LLIST_CAMPAIGN_RUN)/inverted-empty/build
	$(MAKE) -f tools/linux_llist_v1.mk HIA_LLIST_ROOT=$(LLIST_CAMPAIGN_RUN)/inverted-empty native-linux-llist-v1
