# Only included in a disposable source tree. SIMD must stay out of the driver.
obj-y += driver.o crypto.o
ifeq ($(CONFIG_ARM64),y)
CFLAGS_REMOVE_crypto.o += $(CC_FLAGS_NO_FPU)
CFLAGS_crypto.o += $(CC_FLAGS_FPU) -march=armv8-a+crypto
else
CFLAGS_crypto.o += $(CC_FLAGS_FPU) -maes -mno-avx -mstackrealign
endif
