package idpmetadata

import (
	"context"
	"testing"
	"time"
)

func TestRunDrillTenRotationsAcrossThreeTenants(t *testing.T) {
	report, err := RunDrill(context.Background(), DrillConfig{
		Tenants:            3,
		Rounds:             10,
		LoginWorkers:       4,
		RefreshConcurrency: 4,
		MinSuccessRate:     0.999,
		GracePeriod:        time.Minute,
		RefreshTimeout:     DefaultRefreshTimeout,
		InjectFailures:     true,
	})
	if err != nil {
		t.Fatalf("RunDrill returned error: %v", err)
	}
	if !report.OK {
		t.Fatalf("drill report not OK: %+v\nfirst login error=%s\nchecks=%v", report, report.FirstLoginError, report.Checks)
	}
	if report.TotalRotations != 30 {
		t.Fatalf("TotalRotations = %d, want 30", report.TotalRotations)
	}
	if report.InjectedFailures != 2 || report.ExpectedFailures != 2 {
		t.Fatalf("injected failures = %d expected %d", report.InjectedFailures, report.ExpectedFailures)
	}
	if report.Stats.LoginsTotal == 0 || report.Stats.LoginsFailed != 0 || report.Stats.LoginSuccessRate != 1 {
		t.Fatalf("login stats unexpected: %+v", report.Stats)
	}
	if report.Stats.RefreshMax > DefaultRefreshTimeout || report.Stats.RefreshOverBudget != 0 {
		t.Fatalf("refresh budget violated: max=%s over=%d", report.Stats.RefreshMax, report.Stats.RefreshOverBudget)
	}
	for tenant, generation := range report.FinalGenerations {
		if generation != 11 {
			t.Fatalf("tenant %s final generation = %d, want 11", tenant, generation)
		}
	}
}

func TestRunDrillSmallCleanRotation(t *testing.T) {
	report, err := RunDrill(context.Background(), DrillConfig{
		Tenants:            1,
		Rounds:             1,
		LoginWorkers:       2,
		RefreshConcurrency: 2,
		MinSuccessRate:     1,
		GracePeriod:        time.Minute,
		RefreshTimeout:     time.Second,
		InjectFailures:     false,
	})
	if err != nil {
		t.Fatalf("RunDrill: %v", err)
	}
	if !report.OK {
		t.Fatalf("small drill not OK: %+v checks=%v", report, report.Checks)
	}
	if report.TotalRotations != 1 || report.FinalGenerations["tenant-00"] != 2 {
		t.Fatalf("unexpected rotation result: total=%d generations=%v", report.TotalRotations, report.FinalGenerations)
	}
}
