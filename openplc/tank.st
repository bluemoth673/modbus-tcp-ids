(* Water-tank PLC program for OpenPLC v3 - same register map as src/plc_sim.py
   Modbus mapping in OpenPLC:  %QWn  = holding register n,  %QX0.n = coil n
   Values written over Modbus land directly in these variables, so the
   setpoint (HR1) and safety limits (HR10-12) can be changed remotely -
   which is exactly what the attacker abuses. *)
PROGRAM tank
  VAR
    level       AT %QW0  : UINT := 400;
    setpoint    AT %QW1  : UINT := 500;
    pump_speed  AT %QW2  : UINT := 0;
    drain_valve AT %QW3  : UINT := 50;
    high_trip   AT %QW10 : UINT := 900;
    max_speed   AT %QW11 : UINT := 80;
    interlock   AT %QW12 : UINT := 1;
    pump_run    AT %QX0.0 : BOOL;
    drain_open  AT %QX0.1 : BOOL;
    estop       AT %QX0.2 : BOOL;
  END_VAR
  VAR                          (* internal (non-Modbus) variables must be in their own block *)
    tick : INT := 0;
    tmp  : DINT := 0;
  END_VAR

  tick := tick + 1;
  IF tick >= 5 THEN            (* task runs every 100 ms -> update the model every 0.5 s *)
    tick := 0;
    pump_run := (level < setpoint) AND NOT estop;
    IF (interlock <> 0) AND (level >= high_trip) THEN
      pump_run := FALSE;       (* safety interlock *)
    END_IF;
    IF pump_run THEN
      IF max_speed > 100 THEN pump_speed := 100; ELSE pump_speed := max_speed; END_IF;
    ELSE
      pump_speed := 0;
    END_IF;
    tmp := UINT_TO_DINT(level) + UINT_TO_DINT(pump_speed) / 2 - UINT_TO_DINT(drain_valve) / 5;
    IF tmp < 0 THEN tmp := 0; END_IF;
    IF tmp > 1200 THEN tmp := 1200; END_IF;
    level := DINT_TO_UINT(tmp);
    drain_open := drain_valve > 0;
  END_IF;
END_PROGRAM

CONFIGURATION Config0
  RESOURCE Res0 ON PLC
    TASK task0(INTERVAL := T#100ms, PRIORITY := 0);
    PROGRAM instance0 WITH task0 : tank;
  END_RESOURCE
END_CONFIGURATION
