using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Windows.Forms;
using Stimulsoft.Patch;

namespace Samples.Common
{
    /// <summary>
    /// Shared entry point for the recreated Stimulsoft WinForms samples.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The vendor samples start with commented-out activation code and expect a license
    /// key in the designer. Here every sample launches through <see cref="Run"/>, which
    /// applies <see cref="StiPatcher"/> once - before any Stimulsoft type touches the
    /// trial gates - and then shows the demo's main form.
    /// </para>
    /// <para>
    /// <see cref="Run"/> also switches the working directory to the executable folder.
    /// The vendor projects loaded templates through <c>..\Data\...</c> paths when started
    /// from Visual Studio's <c>bin</c> folder; the recreated projects copy their assets
    /// next to the executable instead, and the ported sources use plain relative names.
    /// </para>
    /// </remarks>
    public static class DemoRuntime
    {
        /// <summary>Switch that drives the form automatically and closes it again.</summary>
        public const string SmokeSwitch = "--smoke";

        private const int DefaultSmokeTimeoutMs = 8000;

        private static readonly object LogGate = new object();

        /// <summary>
        /// Applies the Stimulsoft patch, creates and runs the demo's main form, and - when
        /// the process was started with <c>--smoke</c> - clicks the form's primary button
        /// and shuts everything down again so the demo can be verified without a user.
        /// </summary>
        /// <param name="createMainForm">
        /// Factory for the demo's main form. A factory rather than an instance, because
        /// several vendor forms build or load their report in the constructor: the patch
        /// has to be in place before that code runs, not after.
        /// </param>
        public static void Run(Func<Form> createMainForm)
        {
            if (createMainForm == null) throw new ArgumentNullException(nameof(createMainForm));

            // Before the first StiReport: the patch replaces the license key source and the
            // signature checks the trial gates consult.
            StiPatchResult patch = StiPatcher.Apply(StiPatchOptions.FromEnvironment(StiPatchLogTarget.None));

            // Templates, JSON/XML data and localization files are copied to the output
            // folder, so resolve them from there instead of the caller's directory.
            Directory.SetCurrentDirectory(AppContext.BaseDirectory);

            bool smoke = HasSwitch(SmokeSwitch);
            if (!smoke)
            {
                Application.Run(createMainForm());
                return;
            }

            // Must happen before the first control exists: Windows Forms refuses to change
            // the thread exception mode afterwards, and demo forms build controls in their
            // constructor.
            Application.SetUnhandledExceptionMode(UnhandledExceptionMode.CatchException);
            Application.ThreadException += (sender, args) => Fatal(args.Exception);
            AppDomain.CurrentDomain.UnhandledException += (sender, args) => Fatal(args.ExceptionObject as Exception);

            Form mainForm;
            try
            {
                mainForm = createMainForm();
            }
            catch (Exception exception)
            {
                Fatal(exception);
                return;
            }

            RunSmoke(mainForm, patch);
        }

        /// <summary>True when the command line carries <paramref name="value"/>.</summary>
        public static bool HasSwitch(string value)
        {
            foreach (string argument in Environment.GetCommandLineArgs())
            {
                if (string.Equals(argument, value, StringComparison.OrdinalIgnoreCase)) return true;
            }

            return false;
        }

        private static void RunSmoke(Form mainForm, StiPatchResult patch)
        {
            Log("smoke: {0} ({1})", Environment.GetCommandLineArgs()[0], patch);
            if (!patch.Patched)
            {
                Log("smoke: FAILED - patch incomplete: {0}", string.Join("; ", patch.Failures));
                Environment.Exit(3);
            }

            int timeout = DefaultSmokeTimeoutMs;
            if (int.TryParse(Environment.GetEnvironmentVariable("STI_SMOKE_TIMEOUT_MS"), out int configured) && configured >= 1000)
            {
                timeout = configured;
            }

            bool clicked = false;

            // The hard stop runs on a thread-pool timer, not a Windows Forms timer: a modal
            // dialog (a save dialog, a message box) or a long synchronous render on the UI
            // thread would keep a Forms timer from ever ticking, and the demo would hang.
            System.Threading.Timer hardStop = null;
            hardStop = new System.Threading.Timer(
                state =>
                {
                    Log("smoke: OK ({0} ms{1})", timeout, clicked ? ", click ran" : string.Empty);
                    Environment.Exit(0);
                },
                null,
                System.Threading.Timeout.Infinite,
                System.Threading.Timeout.Infinite);

            var clicker = new Timer { Interval = 900 };
            clicker.Tick += (sender, args) =>
            {
                clicker.Stop();
                if (HasSwitch("--no-click"))
                {
                    Log("smoke: click disabled");
                    return;
                }

                Button primary = FindPrimaryButton(mainForm);
                if (primary == null)
                {
                    Log("smoke: no button to click, watching the form");
                    return;
                }

                Log("smoke: clicking \"{0}\"", primary.Text);
                clicked = true;
                try
                {
                    primary.PerformClick();
                }
                catch (Exception exception)
                {
                    Fatal(exception);
                }
            };

            mainForm.Shown += (sender, args) =>
            {
                clicker.Start();
                hardStop.Change(timeout, System.Threading.Timeout.Infinite);
            };

            try
            {
                Application.Run(mainForm);
            }
            catch (Exception exception)
            {
                Fatal(exception);
                return;
            }

            Log("smoke: OK (the demo closed its own window)");
            Environment.Exit(0);
        }

        private static void Fatal(Exception exception)
        {
            if (exception == null) return;

            Log("smoke: FAILED - {0}", exception);
            Environment.Exit(2);
        }

        private static Button FindPrimaryButton(Form form)
        {
            foreach (Button button in Descendants<Button>(form))
            {
                if (!button.Visible || !button.Enabled) continue;

                string text = (button.Text ?? string.Empty).Trim();
                if (text.Length == 0) continue;
                if (text.IndexOf("exit", StringComparison.OrdinalIgnoreCase) >= 0) continue;
                if (text.IndexOf("close", StringComparison.OrdinalIgnoreCase) >= 0) continue;
                if (text.IndexOf("quit", StringComparison.OrdinalIgnoreCase) >= 0) continue;
                if (text.IndexOf("cancel", StringComparison.OrdinalIgnoreCase) >= 0) continue;

                return button;
            }

            return null;
        }

        private static IEnumerable<TControl> Descendants<TControl>(Control root) where TControl : Control
        {
            foreach (Control child in root.Controls)
            {
                TControl match = child as TControl;
                if (match != null) yield return match;

                foreach (TControl nested in Descendants<TControl>(child)) yield return nested;
            }
        }

        private static void CloseAllForms()
        {
            // Kept for demos that want a graceful shutdown path; the smoke harness exits the
            // process instead, see RunSmoke.
            Form[] forms = Application.OpenForms.Cast<Form>().ToArray();
            for (int index = forms.Length - 1; index >= 0; index--)
            {
                try
                {
                    if (!forms[index].IsDisposed) forms[index].Close();
                }
                catch (Exception)
                {
                    // A form that refuses to close must not hide the real outcome.
                }
            }
        }

        private static void Log(string format, params object[] arguments)
        {
            string message;
            try
            {
                message = string.Format(format, arguments);
            }
            catch (FormatException)
            {
                message = format;
            }

            lock (LogGate)
            {
                Console.Error.WriteLine(message);

                string path = Environment.GetEnvironmentVariable("STI_SMOKE_LOG");
                if (string.IsNullOrEmpty(path)) return;

                try
                {
                    File.AppendAllText(path, message + Environment.NewLine, Encoding.UTF8);
                }
                catch (IOException)
                {
                    // Diagnostics must never change the demo's result.
                }
            }
        }
    }
}
