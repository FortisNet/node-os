// SPDX-License-Identifier: GPL-2.0-only
/* The SIMD translation unit is only called between kernel_fpu_begin/end. */
int fw_seal(unsigned char *out, const unsigned char *in, unsigned int len,
            const unsigned char *ad, unsigned int adlen,
            const unsigned char *nonce, const unsigned char *key);
int fw_open(unsigned char *out, const unsigned char *in, unsigned int len,
            const unsigned char *ad, unsigned int adlen,
            const unsigned char *nonce, const unsigned char *key);

/* The kernel integration packages a fixed source manifest. Keep the
 * record state here, outside the SIMD translation unit. */
#ifdef FW_RECORD_RECEIVER
/* Single-owner receive state. The caller checks seq < LIMIT first and
 * commits only authenticated records. Tags lazily invalidate stale words. */
#ifndef FW_REPLAY_CANDIDATE
#define FW_REPLAY_CANDIDATE 8192
#endif
#if FW_REPLAY_CANDIDATE < 64 || FW_REPLAY_CANDIDATE > 8192 || FW_REPLAY_CANDIDATE % 64
#error "Invalid replay window"
#endif
#define FW_WORDS (FW_REPLAY_CANDIDATE / 64 + 1)
struct fw_window {
	u64 bits[FW_WORDS];
	u32 blocks[FW_WORDS], end;
};
static inline bool fw_seen(const struct fw_window *w, u32 seq)
{
	u32 block = seq / 64, i = block % FW_WORDS;

	if (w->end > FW_REPLAY_CANDIDATE && seq < w->end - FW_REPLAY_CANDIDATE)
		return true;
	return w->blocks[i] == block && (w->bits[i] & BIT_ULL(seq % 64));
}
static inline void fw_commit(struct fw_window *w, u32 seq)
{
	u32 block = seq / 64, i = block % FW_WORDS;

	if (w->blocks[i] != block) {
		w->blocks[i] = block;
		w->bits[i] = 0;
	}
	w->bits[i] |= BIT_ULL(seq % 64);
	if (seq >= w->end)
		w->end = seq + 1;
}
#endif
