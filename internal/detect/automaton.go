package detect

type hit struct {
	keyword int
	end     int
}

type automaton struct {
	classOf    [256]uint8
	classCount int
	next       []uint32
	outputs    [][]int
}

func newAutomaton(keywords []string) *automaton {
	a := &automaton{classCount: 1}
	for _, keyword := range keywords {
		for i := 0; i < len(keyword); i++ {
			b := lower(keyword[i])
			if a.classOf[b] == 0 {
				a.classOf[b] = uint8(a.classCount)
				a.classCount++
			}
		}
	}
	for b := 'A'; b <= 'Z'; b++ {
		a.classOf[b] = a.classOf[lower(byte(b))]
	}
	a.addState()
	for index, keyword := range keywords {
		a.insert(index, keyword)
	}
	a.link()
	return a
}

func lower(b byte) byte {
	if b >= 'A' && b <= 'Z' {
		return b + 'a' - 'A'
	}
	return b
}

func (a *automaton) addState() uint32 {
	a.next = append(a.next, make([]uint32, a.classCount)...)
	a.outputs = append(a.outputs, nil)
	return uint32(len(a.outputs) - 1)
}

func (a *automaton) insert(index int, keyword string) {
	if keyword == "" {
		return
	}
	state := uint32(0)
	for i := 0; i < len(keyword); i++ {
		slot := int(state)*a.classCount + int(a.classOf[lower(keyword[i])])
		if a.next[slot] == 0 {
			created := a.addState()
			a.next[slot] = created
		}
		state = a.next[slot]
	}
	a.outputs[state] = append(a.outputs[state], index)
}

func (a *automaton) link() {
	fail := make([]uint32, len(a.outputs))
	var queue []uint32
	for class := range a.classCount {
		if child := a.next[class]; child != 0 {
			queue = append(queue, child)
		}
	}
	for len(queue) > 0 {
		state := queue[0]
		queue = queue[1:]
		for class := range a.classCount {
			slot := int(state)*a.classCount + class
			fallback := a.next[int(fail[state])*a.classCount+class]
			if child := a.next[slot]; child != 0 {
				fail[child] = fallback
				a.outputs[child] = append(a.outputs[child], a.outputs[fallback]...)
				queue = append(queue, child)
			} else {
				a.next[slot] = fallback
			}
		}
	}
}

func (a *automaton) scan(content []byte, report func(hit)) {
	state := uint32(0)
	for i, b := range content {
		state = a.next[int(state)*a.classCount+int(a.classOf[b])]
		if outputs := a.outputs[state]; outputs != nil {
			for _, keyword := range outputs {
				report(hit{keyword: keyword, end: i + 1})
			}
		}
	}
}
