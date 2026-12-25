# ida-hive v3.0.0 — Zero-Cargo, Zero-CMake native Unix Makefile (Linux / macOS)

BUILD     := build
RUSTC     ?= rustc
CC        ?= cc
CXX       ?= c++
UNAME_S   := $(shell uname -s)
UNAME_M   := $(shell uname -m)

ifeq ($(UNAME_S),Darwin)
  IDA_PLAT_DEF := -D__MAC__ -D__UNIX__
  SDK_PLAT     := mac
  LIB_IDA      := libida.tbd
  LIB_IDALIB   := libidalib.tbd
  RPATH_FLAG   := -Wl,-rpath,@executable_path
  LD_STRIP     := -Wl,-dead_strip
else
  IDA_PLAT_DEF := -D__LINUX__ -D__UNIX__
  SDK_PLAT     := linux
  LIB_IDA      := libida.so
  LIB_IDALIB   := libidalib.so
  RPATH_FLAG   := -Wl,-rpath,'$$ORIGIN'
  LD_STRIP     :=
endif

ifneq ($(strip $(IDABIN)),)
  RPATH_FLAG += -Wl,-rpath,"$(IDABIN)"
endif

SDK_SRC = $(if $(shell test -f "$(IDASDK)/src/include/pro.h" && echo yes),$(IDASDK)/src,$(IDASDK))
LIB_DIR = $(SDK_SRC)/lib/$(SDK_ARCH)_$(SDK_PLAT)_64

ifeq ($(filter arm64 aarch64,$(UNAME_M)),)
  ASM_SRC  := worker/asm/kernels_x64_sysv.S
  SDK_ARCH := x64
else
  ASM_SRC  := worker/asm/kernels_arm64.S
  SDK_ARCH := arm64
  IDA_PLAT_DEF += -D__ARM__
endif

C11_SRCS := worker/c11/ih_arena.c worker/c11/ih_buf.c worker/c11/ih_json.c \
            worker/c11/ih_regex.c worker/c11/ih_validate.c worker/c11/ih_proto.c \
            worker/c11/ih_commands.c worker/c11/ih_main.c worker/c11/ih_kernels_ref.c
ABI_SRCS := worker/abi/abi_core.cpp worker/abi/abi_data.cpp worker/abi/abi_analysis.cpp \
            worker/abi/abi_types_flow.cpp worker/abi/abi_plugins.cpp

C11_OBJS := $(patsubst worker/c11/%.c,$(BUILD)/%.o,$(C11_SRCS))
ABI_OBJS := $(patsubst worker/abi/%.cpp,$(BUILD)/%.o,$(ABI_SRCS))
ASM_OBJ  := $(BUILD)/kernels.o

CFLAGS   := -std=c11 -O3 -Wall -Wextra -Werror -fPIC -Iworker/c11
CXXFLAGS := -std=c++17 -O3 -fno-strict-aliasing -fvisibility=hidden -fPIC \
            -Wall -Wextra -Werror=deprecated-declarations -Wno-unused-parameter \
            $(IDA_PLAT_DEF) -D__EA64__=1 -DIDALIB_IMPL -Iworker/c11 -Iworker/abi

.PHONY: all rust test-rust test-c11 worker clean

all: rust test-rust test-c11 worker

$(BUILD):
	mkdir -p $(BUILD)

rust: | $(BUILD)
	$(RUSTC) --edition 2021 --crate-name ida_hive --crate-type bin \
		-C opt-level=3 -C lto=fat -C codegen-units=1 -C strip=symbols -D warnings \
		src/main.rs -o $(BUILD)/ida-hive

test-rust: | $(BUILD)
	$(RUSTC) --edition 2021 --test -D warnings src/main.rs -o $(BUILD)/ida-hive-tests
	$(BUILD)/ida-hive-tests

$(ASM_OBJ): $(ASM_SRC) | $(BUILD)
	$(CC) -O3 -fPIC -c $< -o $@

$(BUILD)/%.o: worker/c11/%.c | $(BUILD)
	$(CC) $(CFLAGS) -c $< -o $@

test-c11: $(BUILD)/ih_arena.o $(BUILD)/ih_buf.o $(BUILD)/ih_json.o \
          $(BUILD)/ih_regex.o $(BUILD)/ih_validate.o $(BUILD)/ih_kernels_ref.o \
          $(ASM_OBJ) worker/tests/test_c11_asm.c
	$(CC) $(CFLAGS) worker/tests/test_c11_asm.c \
		$(BUILD)/ih_arena.o $(BUILD)/ih_buf.o $(BUILD)/ih_json.o \
		$(BUILD)/ih_regex.o $(BUILD)/ih_validate.o $(BUILD)/ih_kernels_ref.o \
		$(ASM_OBJ) -lm -o $(BUILD)/test_c11_asm
	$(BUILD)/test_c11_asm

$(BUILD)/%.o: worker/abi/%.cpp | $(BUILD)
	@test -n "$(IDASDK)" || (echo "IDASDK must be set" && exit 1)
	$(CXX) $(CXXFLAGS) -isystem "$(SDK_SRC)/include" -isystem "$(SDK_SRC)" -c $< -o $@

worker: $(C11_OBJS) $(ASM_OBJ) $(ABI_OBJS)
	@test -n "$(IDASDK)" || (echo "IDASDK must be set" && exit 1)
	$(CXX) -O3 $(C11_OBJS) $(ASM_OBJ) $(ABI_OBJS) \
		"$(LIB_DIR)/$(LIB_IDALIB)" "$(LIB_DIR)/$(LIB_IDA)" \
		$(RPATH_FLAG) $(LD_STRIP) -lm -lpthread -ldl -o $(BUILD)/ida_mcp_worker
	printf '%s\n' "$(CURDIR)/$(BUILD)/ida_mcp_worker" > $(BUILD)/worker-path.txt

clean:
	rm -rf $(BUILD)
