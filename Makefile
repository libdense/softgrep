CC      ?= gcc
CLANG   ?= clang-19
NVCC    ?= nvcc
LEAN    ?= lean
NODE    ?= node
GLEAN   ?= $(HOME)/colony-workflows/glean/.build/toolchain/bin/glean
PREFIX  ?= $(HOME)/.local

CFLAGS_BASE := -std=c11 -O3 -ffp-contract=off -Wall -Wextra -Werror -Iinclude -Ibuild
UNAME_M := $(shell uname -m)
ifeq ($(UNAME_M),x86_64)
  CFLAGS_ARCH := -mavx2 -mbmi2
else
  CFLAGS_ARCH :=
endif

SRCS := src/softgrep_main.c src/sg_iouring_merlin.c src/sg_simd_tier0.c src/sg_t4_regex_jit.c src/sg_vault_pyramid.c src/sg_tier2_engines.c src/sg_v5_v6_engines.c src/sg_deflate_ring.c

.PHONY: all cpu laws glean-law glean-true clean test cuda wasm lean verify bench install uninstall help

all: bin/softgrep bin/softgrep_clang bin/softgrep_daemon

cpu: bin/softgrep bin/softgrep_daemon

laws: glean-law

glean-law: build/softgrep_world.inc

build/softgrep_world.inc: law/softgrep_world.lean
	mkdir -p build receipts
	$(GLEAN) --law-cuda --opt --cuda-occ --seal-out receipts/seal_softgrep_world.json law/softgrep_world.lean > $@

help:
	@echo "softgrep build targets:"
	@echo "  make laws       compile closed pure-glean 0.8.1 world -> build/softgrep_world.inc"
	@echo "  make cpu        build bin/softgrep and bin/softgrep_daemon (gcc/cc)"
	@echo "  make all        build cpu + clang parity binary (bin/softgrep_clang)"
	@echo "  make glean-true build & run -DGLEAN_TRUE (0 wrong) + GCC -O0 parity"
	@echo "  make cuda       build portable sm_86 binary + sm_75 cubin"
	@echo "  make wasm       build 0-import wasm32 core and run node parity test"
	@echo "  make lean       verify all 29 pure-kernel lean 4.37.1 theorems"
	@echo "  make test       run built-in self-test and daemon bus check"
	@echo "  make bench      run 11-regime head-to-head rg / git shootout"
	@echo "  make verify     run full 14-gate clean-room verification suite"
	@echo "  make install    install into PREFIX (default: ~/.local)"
	@echo "  make uninstall  uninstall from PREFIX and stop active watch daemons"
	@echo "  make clean      remove build artifacts under bin/"

bin:
	mkdir -p bin results

bin/softgrep: $(SRCS) include/*.h build/softgrep_world.inc | bin
	$(CC) $(CFLAGS_BASE) $(CFLAGS_ARCH) -fopenmp $(SRCS) -lpthread -o $@

bin/softgrep_o0: $(SRCS) include/*.h build/softgrep_world.inc | bin
	$(CC) -std=c11 -O0 -ffp-contract=off -Wall -Wextra -Werror -Iinclude -Ibuild $(CFLAGS_ARCH) -fopenmp $(SRCS) -lpthread -o $@

bin/softgrep_clang: $(SRCS) include/*.h build/softgrep_world.inc | bin
	$(CLANG) $(CFLAGS_BASE) $(CFLAGS_ARCH) $(SRCS) -lpthread -o $@

bin/softgrep_asan: $(SRCS) include/*.h build/softgrep_world.inc | bin
	$(CLANG) -std=c11 -O1 -g -fsanitize=address,undefined -ffp-contract=off -Wall -Wextra -Werror -Iinclude -Ibuild $(SRCS) -lpthread -o $@

bin/softgrep_glean_true: $(SRCS) include/*.h build/softgrep_world.inc | bin
	$(CC) $(CFLAGS_BASE) $(CFLAGS_ARCH) -DGLEAN_TRUE -fopenmp $(SRCS) -lpthread -o $@

bin/softgrep_clang_glean_true: $(SRCS) include/*.h build/softgrep_world.inc | bin
	$(CLANG) $(CFLAGS_BASE) $(CFLAGS_ARCH) -DGLEAN_TRUE $(SRCS) -lpthread -o $@

bin/softgrep_daemon: src/sg_daemon_hwm1.c src/sg_simd_tier0.c include/*.h build/softgrep_world.inc | bin
	$(CC) $(CFLAGS_BASE) $(CFLAGS_ARCH) src/sg_daemon_hwm1.c src/sg_simd_tier0.c -o $@

glean-true: bin/softgrep_glean_true bin/softgrep_clang_glean_true bin/softgrep_o0
	./bin/softgrep_glean_true --selftest
	./bin/softgrep_clang_glean_true --selftest
	./bin/softgrep_o0 --selftest

cuda: bin/softgrep_gpu_sm86 bin/softgrep_gpu_sm75.cubin

bin/softgrep_gpu_sm86: cuda/softgrep_l2_sm75_sm86.cu include/softgrep_abi.h include/sg_vault_pyramid.h build/softgrep_world.inc | bin
	$(NVCC) -O3 -arch=sm_86 -ccbin clang-14 --fmad=false -Xptxas -v -Iinclude -Ibuild cuda/softgrep_l2_sm75_sm86.cu -o $@

bin/softgrep_gpu_sm75.cubin: cuda/softgrep_l2_sm75_sm86.cu include/softgrep_abi.h include/sg_vault_pyramid.h build/softgrep_world.inc | bin
	$(NVCC) -O3 -arch=sm_75 -ccbin clang-14 --fmad=false -cubin -Xptxas -v -Iinclude -Ibuild cuda/softgrep_l2_sm75_sm86.cu -o $@

wasm: bin/softgrep_core.wasm
	$(NODE) wasm/test_wasm.mjs

bin/softgrep_core.wasm: wasm/softgrep_core_wasm.c include/*.h build/softgrep_world.inc | bin
	clang --target=wasm32 -nostdlib -Os -msimd128 -mbulk-memory -ffp-contract=off -Wall -Wextra -Werror -Iinclude -Ibuild \
		-Wl,--no-entry -Wl,--export-all -Wl,--gc-sections -Wl,--strip-all \
		wasm/softgrep_core_wasm.c -o $@

lean:
	$(LEAN) -DwarningAsError=true lean/SoftGrepProofs.lean

test: cpu
	./bin/softgrep --selftest
	./bin/softgrep_daemon

bench: cpu
	python3 -B -O benchmarks/bench_vs_rg.py

verify: all bin/softgrep_asan
	python3 -B -O verification/verify_softgrep.py

install:
	./scripts/install.sh --prefix "$(PREFIX)"

uninstall:
	./scripts/uninstall.sh --prefix "$(PREFIX)"

clean:
	rm -rf bin/*.o bin/softgrep* results/*.tmp
