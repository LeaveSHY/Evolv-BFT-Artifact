package adaptive

import (
	"fmt"
	"math"
	"math/rand"
	"sync"
)

// ExponentialWeightsExpert is one member of the fixed finite expert catalog
// used by the analytical Category-II reference controller. CertifiedSafe is an
// explicit catalog-construction contract, not a substitute for the runtime
// SafetyFilter or activation certificate checks.
type ExponentialWeightsExpert struct {
	Name          string
	Action        Action
	CertifiedSafe bool
}

// ExponentialWeightsReference is an executable full-information reference for
// the standard exponential-weights argument in the paper. It is deliberately
// separate from FACMAC: every round requires the complete loss vector for the
// fixed expert catalog. Production telemetry supplies only realized feedback,
// so this type is an analysis/test reference unless an external oracle provides
// those counterfactual losses.
//
// When used as a Policy, its selected Action still traverses Controller's
// governance, certified SafetyFilter, epoch gate, and Actuator path. The common
// guards preserve protocol safety; they do not manufacture the full-information
// premise needed for the regret bound.
type ExponentialWeightsReference struct {
	mu             sync.Mutex
	experts        []ExponentialWeightsExpert
	logWeights     []float64
	learningRate   float64
	lossUpperBound float64
	rng            *rand.Rand
	steps          int
	lastExpert     int
}

// NewExponentialWeightsReference constructs a reference controller over a
// fixed, non-empty catalog. Every expert must be marked CertifiedSafe; the
// runtime safety path rechecks the chosen action fail-closed.
func NewExponentialWeightsReference(
	experts []ExponentialWeightsExpert,
	learningRate float64,
	lossUpperBound float64,
	seed int64,
) (*ExponentialWeightsReference, error) {
	if len(experts) == 0 {
		return nil, fmt.Errorf("exponential-weights catalog must not be empty")
	}
	if !isFinitePositive(learningRate) {
		return nil, fmt.Errorf("learning rate must be finite and positive")
	}
	if !isFinitePositive(lossUpperBound) {
		return nil, fmt.Errorf("loss upper bound must be finite and positive")
	}
	cloned := make([]ExponentialWeightsExpert, len(experts))
	for i, expert := range experts {
		if expert.Name == "" {
			return nil, fmt.Errorf("expert %d has an empty name", i)
		}
		if !expert.CertifiedSafe {
			return nil, fmt.Errorf("expert %q is not certified safe", expert.Name)
		}
		cloned[i] = expert
		cloned[i].Action = cloneAction(expert.Action)
	}
	return &ExponentialWeightsReference{
		experts:        cloned,
		logWeights:     make([]float64, len(cloned)),
		learningRate:   learningRate,
		lossUpperBound: lossUpperBound,
		rng:            rand.New(rand.NewSource(seed)), // #nosec G404 -- deterministic experiment reference
		lastExpert:     -1,
	}, nil
}

func (*ExponentialWeightsReference) Name() string {
	return "ew-reference"
}

// Decide samples one expert from the current exponential-weights
// distribution. The observation is consumed by the shared Controller safety
// path after this method returns.
func (p *ExponentialWeightsReference) Decide(_ Observation) Action {
	p.mu.Lock()
	defer p.mu.Unlock()
	distribution := normalizedLogWeights(p.logWeights)
	draw := p.rng.Float64()
	selected := len(distribution) - 1
	cumulative := 0.0
	for i, probability := range distribution {
		cumulative += probability
		if draw < cumulative {
			selected = i
			break
		}
	}
	p.lastExpert = selected
	action := cloneAction(p.experts[selected].Action)
	action.Reason = "ew-reference:" + p.experts[selected].Name
	return action
}

// ObserveFullInformationLosses performs one Hedge update. losses[i] must be
// the counterfactual loss of expert i for the same round and lie in [0,R].
func (p *ExponentialWeightsReference) ObserveFullInformationLosses(losses []float64) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(losses) != len(p.experts) {
		return fmt.Errorf("loss vector has %d entries; catalog has %d", len(losses), len(p.experts))
	}
	for i, loss := range losses {
		if math.IsNaN(loss) || math.IsInf(loss, 0) || loss < 0 || loss > p.lossUpperBound {
			return fmt.Errorf("loss[%d]=%v is outside [0,%v]", i, loss, p.lossUpperBound)
		}
	}
	for i, loss := range losses {
		p.logWeights[i] -= p.learningRate * loss
	}
	// A common offset does not change the distribution and avoids unbounded
	// magnitude over long analysis traces.
	maximum := p.logWeights[0]
	for _, weight := range p.logWeights[1:] {
		if weight > maximum {
			maximum = weight
		}
	}
	for i := range p.logWeights {
		p.logWeights[i] -= maximum
	}
	p.steps++
	return nil
}

// Distribution returns a copy of the current sampling probabilities.
func (p *ExponentialWeightsReference) Distribution() []float64 {
	p.mu.Lock()
	defer p.mu.Unlock()
	return normalizedLogWeights(p.logWeights)
}

// Steps is the number of complete full-information loss vectors applied.
func (p *ExponentialWeightsReference) Steps() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.steps
}

// PotentialBound returns log(K)/gamma + gamma*R^2*T/8, the explicit bound
// implemented by the paper's exponential-potential calculation. It is a bound
// for this full-information reference, not for FACMAC.
func (p *ExponentialWeightsReference) PotentialBound(horizon int) (float64, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if horizon < 0 {
		return 0, fmt.Errorf("horizon must be non-negative")
	}
	return math.Log(float64(len(p.experts)))/p.learningRate +
		p.learningRate*p.lossUpperBound*p.lossUpperBound*float64(horizon)/8.0, nil
}

func normalizedLogWeights(logWeights []float64) []float64 {
	maximum := logWeights[0]
	for _, value := range logWeights[1:] {
		if value > maximum {
			maximum = value
		}
	}
	distribution := make([]float64, len(logWeights))
	total := 0.0
	for i, value := range logWeights {
		distribution[i] = math.Exp(value - maximum)
		total += distribution[i]
	}
	for i := range distribution {
		distribution[i] /= total
	}
	return distribution
}

func isFinitePositive(value float64) bool {
	return value > 0 && !math.IsNaN(value) && !math.IsInf(value, 0)
}
