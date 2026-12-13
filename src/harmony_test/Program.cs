using Stimulsoft.Base;
using Stimulsoft.Patch;

// Stimulsoft.Patch installs a synthetic perpetual license and neutralises the engine's trial
// gates, so no vendor key material is required. Apply() must run before the first
// StiReport is created. Set STI_NO_KEY=1 / STI_NO_SIGBYPASS=1 for the A/B controls.
StiPatcher.Apply(StiPatchOptions.FromEnvironment(StiPatchLogTarget.Console));

HarmonyTest.DemoRunner.Run(!string.IsNullOrEmpty(StiLicense.Key));
