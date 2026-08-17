// Differential-testing host for the Stimulsoft.Base licensing system.
//
// Reads one JSON command per stdin line, answers with one JSON line per
// command, mirroring exactly what the assembly computes for a given key:
// parse outcomes, typed re-serialization (SaveToString), GetCheckBytes,
// signature / username / entitlement / trial verdicts, and the raw
// StiCryptHelper container transform. Internal engine members are reached
// via reflection; public APIs are called directly.
//
// Commands:
//   {"id":..,"cmd":"ping"}
//   {"id":..,"cmd":"analyze-full","key":"..."}          StiLicenseKey.Get + validators
//   {"id":..,"cmd":"analyze-trial","key":"STIT1:..."}   StiTrialLicenseKey.Parse + validators + phase
//   {"id":..,"cmd":"crypt-decrypt","b64":"...","password":"..."}   StiCryptHelper.Decrypt
//   {"id":..,"cmd":"crypt-encrypt","textB64":"...","password":"..."} StiCryptHelper.Encrypt
//   {"id":..,"cmd":"rsa-verify","dataB64":"..","sigB64":"..","modulusB64":"..","hash":"SHA256"}
//   {"id":..,"cmd":"id-protect","text":"...","password":"..."}      StiLicenseIdProtection.Protect
//   {"id":..,"cmd":"id-unprotect","blob":"...","password":"..."}    StiLicenseIdProtection.Unprotect
//   {"id":..,"cmd":"enum-name","ident":2}                          ((StiProductIdent)v).ToString("G")

using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Stimulsoft.Base;
using Stimulsoft.Base.Licenses;
using Stimulsoft.Base.Plans;

internal static class Program
{
    private static readonly JsonSerializerOptions JsonOpts = new()
    {
        Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
    };

    private static MethodInfo SaveToStringMethod =>
        typeof(StiLicenseObject).GetMethod("SaveToString",
            BindingFlags.NonPublic | BindingFlags.Instance | BindingFlags.FlattenHierarchy);

    private static void Main()
    {
        AppDomain.CurrentDomain.AssemblyResolve += (_, _) => null;
        string line;
        while ((line = Console.In.ReadLine()) != null)
        {
            if (string.IsNullOrWhiteSpace(line)) continue;
            JsonDocument doc = null;
            try
            {
                doc = JsonDocument.Parse(line);
                var result = Dispatch(doc.RootElement);
                Console.WriteLine(JsonSerializer.Serialize(result, JsonOpts));
            }
            catch (Exception ex)
            {
                var err = new Dictionary<string, object>
                {
                    ["ok"] = false, ["error"] = ex.GetType().Name,
                    ["message"] = Trunc(ex.Message),
                };
                try { err["id"] = doc!.RootElement.GetProperty("id").GetInt32(); } catch { }
                Console.WriteLine(JsonSerializer.Serialize(err, JsonOpts));
            }
            finally { doc?.Dispose(); }
        }
    }

    private static string Trunc(string s) => s is null ? "" : (s.Length > 300 ? s[..300] : s);

    private static Dictionary<string, object> Dispatch(JsonElement cmd)
    {
        string name = cmd.GetProperty("cmd").GetString();
        var r = new Dictionary<string, object> { ["ok"] = true };
        if (cmd.TryGetProperty("id", out var idEl))
            r["id"] = idEl.GetInt32();

        switch (name)
        {
            case "ping":
                r["assembly"] = typeof(StiLicense).Assembly.GetName().FullName;
                return r;

            case "analyze-full": return AnalyzeFull(cmd, r);
            case "analyze-trial": return AnalyzeTrial(cmd, r);
            case "crypt-decrypt": return CryptDecrypt(cmd, r);
            case "crypt-encrypt": return CryptEncrypt(cmd, r);
            case "rsa-verify": return RsaVerify(cmd, r);
            case "id-protect":
                r["blob"] = StiLicenseIdProtection.Protect(
                    cmd.GetProperty("text").GetString(), cmd.GetProperty("password").GetString());
                return r;
            case "id-unprotect":
                r["text"] = StiLicenseIdProtection.Unprotect(
                    cmd.GetProperty("blob").GetString(), cmd.GetProperty("password").GetString());
                return r;
            case "enum-name":
                r["name"] = ((StiProductIdent)cmd.GetProperty("ident").GetInt64()).ToString("G");
                return r;
            default:
                r["ok"] = false; r["error"] = "unknown command"; return r;
        }
    }

    private static Dictionary<string, object> AnalyzeFull(JsonElement cmd, Dictionary<string, object> r)
    {
        string key = cmd.GetProperty("key").GetString();
        StiLicenseKey parsed = null;
        try { parsed = StiLicenseKey.Get(key); }
        catch (Exception ex)
        {
            r["parseOk"] = false; r["exType"] = ex.GetType().Name; r["exMessage"] = Trunc(ex.Message);
            return r;
        }
        if (parsed == null) { r["parseOk"] = false; r["nullKey"] = true; return r; }
        r["parseOk"] = true;

        r["saveToString"] = Convert.ToBase64String(Encoding.UTF8.GetBytes(
            (string)SaveToStringMethod.Invoke(parsed, null)));
        r["checkBytes"] = Convert.ToBase64String(parsed.GetCheckBytes());
        try
        {
            byte[] sig = parsed.GetSignatureBytes();
            r["signatureLen"] = sig.Length;
        }
        catch (Exception ex) { r["signatureError"] = ex.GetType().Name; }

        r["signatureValid"] = InvokeStatic(typeof(StiLicense), "IsValidLicenseKey", parsed);
        r["userNameValid"] = InvokeStatic(typeof(StiLicense), "IsValidUserName", parsed.UserName);
        r["validOnNetFramework"] = InvokeStatic(typeof(StiLicenseKeyValidator), "IsValidOnNetFramework", parsed);
        r["validOnWebFramework"] = InvokeStatic(typeof(StiLicenseKeyValidator), "IsValidOnWebFramework", parsed);
        r["validOnAnyPlatform"] = InvokeStatic(typeof(StiLicenseKeyValidator), "IsValidOnAnyPlatform", parsed);
        r["isTrial"] = InvokeStatic(typeof(StiLicenseKeyValidator), "IsTrial", parsed);
        return r;
    }

    private static Dictionary<string, object> AnalyzeTrial(JsonElement cmd, Dictionary<string, object> r)
    {
        string key = cmd.GetProperty("key").GetString();
        StiTrialLicenseKey parsed = null;
        try { parsed = StiTrialLicenseKey.Parse(key); }
        catch (Exception ex)
        {
            r["parseOk"] = false; r["exType"] = ex.GetType().Name; r["exMessage"] = Trunc(ex.Message);
            return r;
        }
        if (parsed == null) { r["parseOk"] = false; r["nullKey"] = true; return r; }
        r["parseOk"] = true;

        r["saveToString"] = Convert.ToBase64String(Encoding.UTF8.GetBytes(
            (string)SaveToStringMethod.Invoke(parsed, null)));
        r["checkBytes"] = Convert.ToBase64String(parsed.GetCheckBytes());
        try
        {
            byte[] sig = parsed.GetSignatureBytes();
            r["signatureLen"] = sig.Length;
        }
        catch (Exception ex) { r["signatureError"] = ex.GetType().Name; }

        r["periodValid"] = StiTrialLicenseValidator.IsValidPeriod(parsed);
        r["signatureValid"] = StiTrialLicenseValidator.IsValidSignature(parsed);
        r["isActive"] = parsed.IsActive;
        r["isExpired"] = parsed.IsExpired;

        // Phase requires the key installed in the static slot; only then is
        // GetPhase side-effect free (otherwise it would hit the usage store).
        try
        {
            StiTrialLicense.Key = key;
            r["phase"] = StiTrialState.GetPhase().ToString("G");
            r["daysLeft"] = StiTrialState.GetDaysLeft();
        }
        catch (Exception ex)
        {
            r["setFailed"] = Trunc(ex.Message);
        }
        return r;
    }

    private static Dictionary<string, object> CryptDecrypt(JsonElement cmd, Dictionary<string, object> r)
    {
        byte[] blob = Convert.FromBase64String(cmd.GetProperty("b64").GetString());
        string password = cmd.GetProperty("password").GetString();
        try
        {
            byte[] plain = StiCryptHelper.Decrypt(blob, password);
            r["plainB64"] = Convert.ToBase64String(plain);
        }
        catch (Exception ex)
        {
            r["ok"] = false; r["error"] = ex.GetType().Name; r["message"] = Trunc(ex.Message);
        }
        return r;
    }

    private static Dictionary<string, object> CryptEncrypt(JsonElement cmd, Dictionary<string, object> r)
    {
        byte[] plain = Convert.FromBase64String(cmd.GetProperty("textB64").GetString());
        string password = cmd.GetProperty("password").GetString();
        try
        {
            r["b64"] = Convert.ToBase64String(StiCryptHelper.Encrypt(plain, password));
        }
        catch (Exception ex)
        {
            r["ok"] = false; r["error"] = ex.GetType().Name; r["message"] = Trunc(ex.Message);
        }
        return r;
    }

    private static Dictionary<string, object> RsaVerify(JsonElement cmd, Dictionary<string, object> r)
    {
        byte[] data = Convert.FromBase64String(cmd.GetProperty("dataB64").GetString());
        byte[] sig = Convert.FromBase64String(cmd.GetProperty("sigB64").GetString());
        byte[] modulus = Convert.FromBase64String(cmd.GetProperty("modulusB64").GetString());
        string hash = cmd.GetProperty("hash").GetString();
        using var rsaAlg = RSA.Create();
        rsaAlg.ImportParameters(new RSAParameters
        {
            Modulus = modulus,
            Exponent = new byte[] { 1, 0, 1 },
        });
        r["valid"] = rsaAlg.VerifyData(data, sig,
            hash == "SHA256" ? HashAlgorithmName.SHA256 : HashAlgorithmName.SHA1,
            RSASignaturePadding.Pkcs1);
        return r;
    }

    private static bool InvokeStatic(Type type, string method, params object[] args)
    {
        try
        {
            var mi = type.GetMethod(method, BindingFlags.NonPublic | BindingFlags.Static);
            return (bool)mi.Invoke(null, args);
        }
        catch (Exception ex) when (ex.InnerException != null || ex is TargetInvocationException)
        {
            return false;
        }
    }
}
