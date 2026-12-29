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

        // Windows account names keep their spelling in the UI. Only the
        // OpenSSH rule token is lowercased and quoted when necessary.
        public static string RuleUser(string name)
        {
            if (!ValidName(name)) throw new ArgumentException("Choose a valid local account.");
            name=name.ToLowerInvariant();
            return name.Contains(" ") ? "\""+name+"\"" : name;
        }

        public static string Command(string name,int port,string ip)
        {
            IPAddress address;
            if (!ValidName(name) || port<1 || port>65535 || !IPAddress.TryParse(ip,out address)) return "";
            string login = name.Contains(" ") ? "-l \"" + name + "\" " : name + "@";
            return "ssh -p " + port.ToString(CultureInfo.InvariantCulture) + " " + login + address;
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

        public static void PasswordLength(SecureString value)
        {
            if (value==null || value.Length==0) throw new ArgumentException("Enter a password.");
            if (value.Length>127) throw new ArgumentException("Use at most 127 characters for the password.");
        }

        public static void Password(SecureString next, SecureString confirm)
        {
            PasswordLength(next);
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
        private const string BlockTag = "# SSHDesk.Block";
        private readonly Dictionary<string,Span> blocked = new Dictionary<string,Span>(StringComparer.OrdinalIgnoreCase);
        private static readonly Regex Denied = new Regex(@"^DenyUsers (?:""(?<account>[^""]+)""|(?<account>[^ ]+)) # SSHDesk\.Block$");
        public readonly bool Dedicated;
        public bool IsBlocked(string name) { return name!=null && blocked.ContainsKey(name); }
        public bool IsExcluded(string name)
        {
            return IsBlocked(name) || (Only!="" && !string.Equals(Only,name,StringComparison.OrdinalIgnoreCase));
        }

        public string Access(string name,bool block)
        {
            if (!Input.ValidName(name)) throw new ArgumentException("Choose a valid local account.");
            if (Locked!="" || AccessRules || Only!="")
                throw new InvalidOperationException("Resolve the existing access rules first. No SSH policy was replaced.");
            name=name.ToLowerInvariant();
            Span span;
            bool exists=blocked.TryGetValue(name,out span);
            if (exists==block) return Text;
            if (!block) return Text.Remove(span.Start,span.Length);
            return "DenyUsers "+Input.RuleUser(name)+" "+BlockTag+newline+Text;
        }

        internal string AfterDeletion(string name)
        {
            if (string.Equals(Only,name,StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException("This is the only allowed SSH account. Choose another account or clear 'Allow only this account' and apply the change first.");
            Span rule;
            if (!blocked.TryGetValue(name,out rule)) return Text;
            if (Locked!="" || AccessRules) throw new InvalidOperationException("Resolve the conflicting OpenSSH rules before removing this blocked user.");
            return Text.Remove(rule.Start,rule.Length);
        }

        internal string WithoutBlocks()
        {
            var result=new StringBuilder(Text);
            foreach (var span in blocked.Values.OrderByDescending(s=>s.Start)) result.Remove(span.Start,span.Length);
            return result.ToString();
        }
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
            try
            {
                text=DedicatedConfig.Mask(text);
                Dedicated=text!=Text;
            }
            catch (System.IO.InvalidDataException ex) { Locked=ex.Message; }
            bool match = false;
            bool unbound = false;
            foreach (Match row in Regex.Matches(text, @"[^\r\n]*(?:\r\n|\n|\r|\z)"))
            {
                string line = row.Value.TrimEnd('\r','\n');
                if (string.IsNullOrWhiteSpace(line) || line.TrimStart().StartsWith("#")) continue;
                Match deny=Denied.Match(line);
                if (deny.Success && !match && Input.ValidName(deny.Groups["account"].Value))
                {
                    string account=deny.Groups["account"].Value;
                    if (blocked.ContainsKey(account) || account!=account.ToLowerInvariant())
                        Locked="Modified or duplicate SSH Desk block rule. Review sshd_config.";
                    blocked[account]=new Span(row.Index,row.Length);
                    continue;
                }
                if (line.Contains(BlockTag)) Locked="Modified SSH Desk block rule. Review sshd_config.";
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
            if (Dedicated && (port!=Port || only!=""))
                throw new InvalidOperationException("Disable dedicated SSH administrators before changing the shared port or restricting sign-in to a single user.");
            if (IsBlocked(only)) throw new InvalidOperationException("Allow SSH for this account before making it the only user.");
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
                    prefix += "AllowUsers " + Input.RuleUser(only) + " " + Marker + newline;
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
        public DedicatedProfile[] Profiles=new DedicatedProfile[0];
        public BindAddress[] Bindings=new BindAddress[0];
        public string ProfileError="";
        public LocalUser[] Users = new LocalUser[0];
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
        internal string PlanRemoval(LocalUser selected,Status expected)
        {
            Accounts.CheckStandard(selected,Users);
            if (!Installed || ConfigError!="" || expected==null || Computer!=expected.Computer ||
                Config.Text!=expected.Config.Text || Running!=expected.Running || LivePort!=expected.LivePort)
                throw new InvalidOperationException("The OpenSSH settings changed. Click Refresh and try again.");
            if (Config.IsBlocked(selected.Name) && Running && (Disabled || LivePort==0 || Problem!=""))
                throw new InvalidOperationException("Check Windows OpenSSH before removing this account's block rule.");
            return Config.AfterDeletion(selected.Name);
        }
        public string Command(string ip,string name=null)
        {
            if (name==null) name=User;
            if (!Running || LivePort==0 || Config.IsExcluded(name)) return "";
            return Input.Command(name,LivePort,ip);
        }
    }

    internal sealed class Change : IDisposable
    {
        public Status Before;
        public int Port;
        public string User;
        public LocalAdmin Admin;
        public LocalUser AccessUser;
        public bool Block;
        public void CheckAccessUser(LocalUser[] users)
        {
            if (AccessUser==null || AccessUser.Unavailable || !AccessUser.Matches(User) ||
                !users.Any(u=>!u.Unavailable && u.Matches(User) && u.Sid==AccessUser.Sid && u.Admin==AccessUser.Admin))
                throw new InvalidOperationException("This account has changed. Refresh before changing SSH access.");
        }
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
            if (!Create && Before.Users.Any(u=>u.Unavailable && u.Matches(User)))
                throw new InvalidOperationException("This Windows account is unavailable. Check its status in Windows.");
            if (Before.ConfigError != "") throw new InvalidOperationException(Before.ConfigError);
            if (AccessUser!=null)
            {
                CheckAccessUser(Before.Users);
                if (Create || ChangePassword || Admin!=null || SingleUser || Port!=Before.Config.Port ||
                    !Before.Running || Before.LivePort!=Port || LanPort!=Before.LanPort)
                    throw new InvalidOperationException("Only SSH access can change here. Check the OpenSSH service first.");
                Edited=Before.Config.Access(User,Block);
                return;
            }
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
