/* SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause */
#ifndef _LIB_LZ4_CURRENT_H
#define _LIB_LZ4_CURRENT_H

int lz4_v111_compress_fast_extState(void *state, const char *src, char *dst,
				   int src_size, int dst_capacity,
				   int acceleration);
int lz4_v111_decompress_safe(const char *src, char *dst, int compressed_size,
			     int dst_capacity);
int lz4_v111_decompress_safe_partial(const char *src, char *dst,
				     int compressed_size, int target_output,
				     int dst_capacity);

#endif
