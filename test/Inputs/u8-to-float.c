// Bytes to floats in [0, 1]: vectorized as zero-extended lanes, a lane-wise
// int -> float conversion (uitofp nneg <4 x i32>) and a multiply by 1/255.
void u8_to_float(const unsigned char *in, float *out, unsigned long n) {
  for (unsigned long i = 0; i < n; ++i)
    out[i] = in[i] * (1.0f / 255.0f);
}
// And back, truncating: fptosi <4 x float> with the out-of-range lanes
// selected to 0x80000000 (cvttps2dq).
void float_to_i32(const float *in, int *out) {
  for (int i = 0; i < 4; ++i)
    out[i] = (int)in[i];
}
