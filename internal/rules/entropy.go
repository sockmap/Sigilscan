package rules

import "math"

func Entropy(text string) float64 {
	if text == "" {
		return 0
	}
	var counts [256]int
	for i := 0; i < len(text); i++ {
		counts[text[i]]++
	}
	total := float64(len(text))
	bits := 0.0
	for _, count := range counts {
		if count > 0 {
			share := float64(count) / total
			bits -= share * math.Log2(share)
		}
	}
	return bits
}
