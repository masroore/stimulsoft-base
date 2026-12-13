using Stimulsoft.Base;
using harmony_test;

// StiPatcher installs a synthetic perpetual license and neutralises the engine's
// trial gates, so no vendor key material is required. Set STI_NO_KEY=1 to skip
// the installation and prove that the gates themselves are already neutralised.
_ = new StiPatcher();

HarmonyTest.DemoRunner.Run(!string.IsNullOrEmpty(StiLicense.Key));
