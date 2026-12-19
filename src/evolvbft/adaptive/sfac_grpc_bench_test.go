package adaptive

import (
	"context"
	"net"
	"sort"
	"testing"
	"time"

	pb "evolvbft/evolvbft/adaptive/proto"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

// echoSFACServer implements SFACServiceServer returning immediate responses.
// This measures pure gRPC framework + JSON codec overhead.
type echoSFACServer struct{}

func (s *echoSFACServer) Decide(_ context.Context, req *pb.SFACRequest) (*pb.SFACResponse, error) {
	actions := make([]*pb.SFACAgentAction, len(req.Instances))
	for i, inst := range req.Instances {
		actions[i] = &pb.SFACAgentAction{InstanceID: inst.InstanceID}
	}
	return &pb.SFACResponse{Actions: actions, Value: 0.5}, nil
}

func (s *echoSFACServer) Feedback(_ context.Context, _ *pb.TrajectorySample) (*pb.SFACAck, error) {
	return &pb.SFACAck{Success: true}, nil
}

func (s *echoSFACServer) Reset(_ context.Context, _ *pb.ResetRequest) (*pb.SFACAck, error) {
	return &pb.SFACAck{Success: true}, nil
}

func (s *echoSFACServer) Health(_ context.Context, _ *pb.HealthRequest) (*pb.HealthResponse, error) {
	return &pb.HealthResponse{Ready: true, ModelVersion: "echo", DecisionsServed: 0}, nil
}

func TestSFACGRPCBridgeRoundTrip(t *testing.T) {
	// Start echo gRPC server
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := lis.Addr().String()

	srv := grpc.NewServer()
	pb.RegisterSFACServiceServer(srv, &echoSFACServer{})
	go func() { _ = srv.Serve(lis) }()
	defer srv.GracefulStop()

	// Wait for server ready
	time.Sleep(50 * time.Millisecond)

	// Connect client
	conn, err := grpc.NewClient(addr,
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithDefaultCallOptions(grpc.CallContentSubtype("json")),
	)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	client := pb.NewSFACServiceClient(conn)

	// Build realistic request (m=10 instances, ~25 agents each)
	req := &pb.SFACRequest{
		Epoch:        1,
		NumInstances: 10,
	}
	for i := 0; i < 10; i++ {
		inst := &pb.SFACInstanceRequest{
			InstanceID:     uint64(i),
			ValidatorCount: 25,
			Throughput:     50000,
			Latency:        12.5,
		}
		for j := 0; j < 25; j++ {
			inst.TrustFeatures = append(inst.TrustFeatures, &pb.SFACTrustFeature{
				AgentID:          uint64(j),
				TimeoutRate:      0.01,
				EquivocationRate: 0.001,
				ViewChangeRate:   0.005,
				MeanLatency:      10.5,
				StdLatency:       2.3,
			})
		}
		req.Instances = append(req.Instances, inst)
	}

	// Exercise repeated round trips, validate the wire-level contract, and retain
	// the observed latency as a diagnostic measurement.  The measurement is
	// intentionally non-gating: scheduler, race instrumentation, and host load
	// make a fixed wall-clock threshold flaky.
	const warmupCalls = 100
	const measurementCalls = 1000
	latencies := make([]time.Duration, 0, measurementCalls)
	for i := 0; i < warmupCalls+measurementCalls; i++ {
		start := time.Now()
		resp, err := client.Decide(context.Background(), req)
		elapsed := time.Since(start)
		if err != nil {
			t.Fatalf("Decide call %d failed: %v", i, err)
		}
		if resp.Value != 0.5 || len(resp.Actions) != len(req.Instances) {
			t.Fatalf("Decide call %d returned malformed response: value=%v actions=%d want value=0.5 actions=%d", i, resp.Value, len(resp.Actions), len(req.Instances))
		}
		for j, action := range resp.Actions {
			if action.InstanceID != req.Instances[j].InstanceID {
				t.Fatalf("Decide call %d action %d has instance ID %d, want %d", i, j, action.InstanceID, req.Instances[j].InstanceID)
			}
		}
		if i >= warmupCalls {
			latencies = append(latencies, elapsed)
		}
	}

	sort.Slice(latencies, func(i, j int) bool { return latencies[i] < latencies[j] })
	var total time.Duration
	for _, latency := range latencies {
		total += latency
	}
	p99Index := int(0.99 * float64(len(latencies)))
	t.Logf("SFAC gRPC bridge latency (echo, m=10, 250 agents): mean=%v median=%v p99=%v min=%v max=%v",
		total/time.Duration(len(latencies)), latencies[len(latencies)/2], latencies[p99Index], latencies[0], latencies[len(latencies)-1])
}
