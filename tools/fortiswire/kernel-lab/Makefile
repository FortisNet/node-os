# Only included in a disposable source tree. SIMD must stay out of the driver.
obj-y += driver.o crypto.o
CFLAGS_crypto.o += $(CC_FLAGS_FPU) -maes -mno-avx -mstackrealign
