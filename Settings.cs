using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Net;
using System.Security;
using System.Text;
using System.Text.RegularExpressions;
using System.Runtime.InteropServices;

namespace SSHDesk
{
    internal static class Input
    {
        public static int Port(string value)
        {
            int n;
            if (value == null || !int.TryParse(value.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out n)
                || n < 1 || n > 65535)
                throw new ArgumentException("Enter a port number from 1 to 65535.");
            return n;
        }

        public static bool ValidName(string name)
        {
            return name != null && Regex.IsMatch(name, @"\A[\p{L}\p{Nd}_][\p{L}\p{Nd}\p{M}_. -]{0,19}\z")
                && !name.EndsWith(".", StringComparison.Ordinal) && !name.EndsWith(" ",StringComparison.Ordinal);
        }

        public static bool Same(SecureString x, SecureString y)
        {
            if (x.Length != y.Length) return false;
            IntPtr a = IntPtr.Zero;
            IntPtr b = IntPtr.Zero;
            try
            {
                a = Marshal.SecureStringToGlobalAllocUnicode(x);
                b = Marshal.SecureStringToGlobalAllocUnicode(y);
                int diff = 0;
                for (int i = 0; i < x.Length; i++)
                    diff |= Marshal.ReadInt16(a, i * 2) ^ Marshal.ReadInt16(b, i * 2);
                return diff == 0;
            }
            finally
            {
                if (a != IntPtr.Zero) Marshal.ZeroFreeGlobalAllocUnicode(a);
                if (b != IntPtr.Zero) Marshal.ZeroFreeGlobalAllocUnicode(b);
            }
        }

        public static void Password(SecureString next, SecureString confirm)
        {
            if (next == null || next.Length < 12 || next.Length > 127)
                throw new ArgumentException("Use 12 to 127 characters for the new password.");
            if (confirm == null || !Same(next, confirm))
                throw new ArgumentException("The new passwords do not match. Enter them again.");
            IntPtr p = Marshal.SecureStringToGlobalAllocUnicode(next);
            try
            {
                bool visible = false;
                for (int i = 0; i < next.Length; i++)
                {
                    char c = (char)Marshal.ReadInt16(p, i * 2);
                    if (char.IsControl(c)) throw new ArgumentException("Remove control characters from the password.");
                    visible |= !char.IsWhiteSpace(c);
                }
                if (!visible) throw new ArgumentException("Your password needs at least one non-space character.");
            }
            finally { Marshal.ZeroFreeGlobalAllocUnicode(p); }
        }
    }

    // Preserve every original byte of UTF-8 text outside the exact directives we own or edit.
    internal sealed class SshConfig
    {
        public readonly string Text;
        public readonly int Port;
        public readonly string Only = "";
        public readonly bool AccessRules, PasswordRestricted;
        public readonly string Locked = "";
        private readonly string newline;
        private readonly List<Span> numbers = new List<Span>();
        private readonly List<int> globalPorts = new List<int>();
        private readonly List<int> boundPorts = new List<int>();
        private readonly bool needsPortLine;
        private readonly Span managed;
        private const string Marker = "# SSHDesk.SingleUser";
        private static readonly Regex Key = new Regex(@"^[ \t]*(?<key>[a-zA-Z][a-zA-Z0-9]*)(?:[ \t]*=[ \t]*|[ \t]+)(?<value>[^#]*?)\s*(?:#.*)?$",
            RegexOptions.CultureInvariant);
        private static readonly Regex Owned = new Regex(@"^AllowUsers (?:""(?<account>[^""]+)""|(?<account>[^ ]+)) # SSHDesk\.SingleUser$");
        private class Span
        {
            public int Start, Length;
            public string Replacement;
            public Span(int start, int length) { Start = start; Length = length; }
        }

        public SshConfig(string text)
        {
            Text = text;
            newline = text.Contains("\r\n") || !text.Contains("\n") ? "\r\n" : "\n";
            bool match = false;
            bool unbound = false;
            foreach (Match row in Regex.Matches(text, @"[^\r\n]*(?:\r\n|\n|\r|\z)"))
            {
                string line = row.Value.TrimEnd('\r','\n');
                if (line.Length == 0 || line.TrimStart().StartsWith("#")) continue;
                Match own = Owned.Match(line);
                if (own.Success && !match && Input.ValidName(own.Groups["account"].Value))
                {
                    if (managed != null) Locked = "Duplicate SSH Desk access rules found. Review sshd_config.";
                    Only = own.Groups["account"].Value;
                    managed = new Span(row.Index, row.Length);
                    continue;
                }
                if (line.Contains(Marker)) Locked = "SSH Desk found a manual change to its access rule. Review sshd_config.";
                Match item = Key.Match(line);
                if (!item.Success) { Locked = "SSH Desk could not safely read one of the settings in sshd_config."; continue; }
                string k = item.Groups["key"].Value.ToLowerInvariant();
                Group token = item.Groups["value"];
                string value = token.Value.Trim().Trim('"');
                string lower = value.ToLowerInvariant();
                if (k == "include") Locked = "This configuration includes other files. Manage ports and sign-in rules in sshd_config.";
                if (k == "match") match = true;
                if (k == "allowusers" || k == "allowgroups" || k == "denyusers" || k == "denygroups")
                    AccessRules = true;
                if ((k == "passwordauthentication" && lower != "yes") ||
                    (k == "authenticationmethods" && lower != "any" &&
                     !Regex.Split(lower, @"\s+").Contains("password"))) PasswordRestricted = true;
                if (match || (k != "port" && k != "listenaddress")) continue;
                if (k == "listenaddress")
                {
                    // Recognize name:port and [IPv6]:port. An unbracketed IPv6 address has no port.
                    if (Regex.IsMatch(value, @"\s")) { Locked = "SSH Desk could not safely edit ListenAddress. Review sshd_config."; continue; }
                    if (!(value.StartsWith("[") && value.Contains("]:")) && value.Count(c => c == ':') != 1)
                    { unbound = true; continue; }
                    value = value.Substring(value.LastIndexOf(':') + 1);
                }
                int n;
                if (!int.TryParse(value,NumberStyles.None,CultureInfo.InvariantCulture,out n) || n < 1 || n > 65535)
                { Locked = "Invalid port format in sshd_config."; continue; }
                numbers.Add(new Span(row.Index + token.Index + token.Value.LastIndexOf(value,StringComparison.Ordinal),value.Length));
                if (k == "port") globalPorts.Add(n);
                else boundPorts.Add(n);
            }
            needsPortLine = globalPorts.Count == 0 && (boundPorts.Count == 0 || unbound);
            if (needsPortLine) globalPorts.Add(22);
            var ports = globalPorts.Concat(boundPorts).Distinct().ToArray();
            Port = ports.Length > 0 ? ports[0] : 22;
            if (ports.Length > 1) Locked = "This server uses multiple ports. Manage them in sshd_config to preserve every listener.";
        }

        public string Edit(int port, string only)
        {
            if (port < 1 || port > 65535) throw new ArgumentOutOfRangeException("port");
            only = (only ?? "").ToLowerInvariant();
            if (only != "" && !Input.ValidName(only)) throw new ArgumentException("Enter a valid local username.");
            if (port == Port && only == Only) return Text;
            if (Locked.Length > 0) throw new InvalidOperationException(Locked);
            string prefix = "";
            var edits = new List<Span>();
            if (port != Port)
            {
                string s = port.ToString(CultureInfo.InvariantCulture);
                if (needsPortLine) prefix = "Port " + s + newline;
                foreach (var n in numbers) edits.Add(new Span(n.Start,n.Length){ Replacement = s });
            }
            if (only != Only)
            {
                if (AccessRules) throw new InvalidOperationException("Existing sign-in rules are in effect. SSH Desk will leave those rules in place.");
                if (managed != null) edits.Add(new Span(managed.Start,managed.Length){ Replacement = "" });
                if (only.Length != 0)
                    prefix += "AllowUsers " + (only.Contains(" ") ? "\"" + only + "\"" : only) + " " + Marker + newline;
            }
            var sb = new StringBuilder(Text);
            foreach (Span e in edits.OrderByDescending(x => x.Start))
                sb.Remove(e.Start,e.Length).Insert(e.Start,e.Replacement);
            return prefix + sb.ToString();
        }
    }

    internal sealed class Status
    {
        public string Computer = Environment.MachineName;
        public bool SupportsFeature = true;
        public bool Installed, Running, Disabled;
        public int LivePort;
        public string[] Addresses = new string[0];
        public string User = "";
        public LocalAdmin[] Admins = new LocalAdmin[0];
        public string AdminError = "";
        public LocalAdmin AdminFor(string name)
        {
            return Admins.FirstOrDefault(a=>a.Matches(name));
        }
        public string Problem = "";
        public string ConfigError = "";
        public string RuleError = "";
        public int LanPort;
        public SshConfig Config = new SshConfig("");
        public int Port { get { return LivePort == 0 ? Config.Port : LivePort; } }
        public string Command(string ip)
        {
            IPAddress address;
            if (!Running || LivePort == 0 || !Input.ValidName(User) || !IPAddress.TryParse(ip, out address)) return "";
            string login = User.Contains(" ") ? "-l \"" + User + "\" " : User + "@";
            return "ssh -p " + LivePort.ToString(CultureInfo.InvariantCulture) + " " + login + address;
        }
    }

    internal sealed class Change : IDisposable
    {
        public Status Before;
        public int Port;
        public string User;
        public LocalAdmin Admin;
        public bool Create, ChangePassword, SingleUser, Lan;
        public SecureString Old, Next, Confirmation;
        public string Edited;
        public int LanPort { get { return Lan ? Port : 0; } }

        public void CheckAdmin(LocalAdmin[] admins)
        {
            if (Admin==null || Create || ChangePassword || !Admin.Matches(User) ||
                !admins.Any(a=>a.Matches(User) && a.Sid==Admin.Sid))
                throw new InvalidOperationException("The selected administrator is unavailable or has changed. Click Refresh and select an enabled local administrator.");
        }

        public void Check()
        {
            if (Admin!=null) CheckAdmin(Before.Admins);
            if (!Input.ValidName(User))
                throw new ArgumentException("Use 1 to 20 letters, numbers, spaces, underscores, dots or hyphens. Start with a letter, number or underscore. Do not end with a space or dot.");
            if (Port < 1 || Port > 65535) throw new ArgumentException("Enter a valid TCP port.");
            if (Before.ConfigError != "") throw new InvalidOperationException(Before.ConfigError);
            if (Create || ChangePassword)
            {
                if (Before.Config.PasswordRestricted)
                    throw new InvalidOperationException("SSH policy restricts password sign-in. Review authentication in sshd_config. The account is unchanged.");
                if (!Create && (Old == null || Old.Length == 0))
                    throw new ArgumentException("Enter your current Windows password or select New account to create a separate user.");
                Input.Password(Next, Confirmation);
            }
            Edited = Before.Config.Edit(Port, SingleUser ? User : "");
        }
        public void Dispose()
        {
            if (Old != null) Old.Dispose();
            if (Next != null) Next.Dispose();
            if (Confirmation != null) Confirmation.Dispose();
        }
    }
}
