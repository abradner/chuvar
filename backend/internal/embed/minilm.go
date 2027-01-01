package embed

// miniLM is the model that chuvar is going to use: all-MiniLM-L6-v2, rounded to 8
// bits, with the mean of its word pieces as the vector. Why this one:
// docs/curation-model-spike.md.
var miniLM = Identity{
	Name:    "all-MiniLM-L6-v2/Q8_0/mean",
	Version: "leliuga/all-MiniLM-L6-v2-GGUF:ddf2e25d5b8530422e7b14aa39f33a657ff9aec0",
	SHA256:  "e5ec722e8c82dc4ffaf965175ca472f5da3f97b695590b5b0780bdbfa29bcaf3",
}
