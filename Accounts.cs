using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security;
using System.Security.Principal;
using Microsoft.Win32;

namespace SSHDesk
{
    internal static partial class Accounts
    {
        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct User1
        {
            [MarshalAs(UnmanagedType.LPWStr)] public string Name;
            public IntPtr Password;
            public uint Age, Privilege;
            public IntPtr Home;
            [MarshalAs(UnmanagedType.LPWStr)] public string Comment;
            public uint Flags;
            public IntPtr Script;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct User23
        {
            public IntPtr Name, FullName, Comment;
            public uint Flags;
            public IntPtr Sid;
        }

        [DllImport("netapi32.dll", CharSet = CharSet.Unicode)]
        private static extern int NetUserAdd(string server, int level, ref User1 info, out int error);
        [DllImport("netapi32.dll", CharSet = CharSet.Unicode)]
        private static extern int NetUserChangePassword(string server, string user, IntPtr previous, IntPtr next);
        [DllImport("netapi32.dll", CharSet = CharSet.Unicode)]
        private static extern int NetUserGetInfo(string server, string name, int level, out IntPtr info);
        [DllImport("netapi32.dll", CharSet = CharSet.Unicode)]
        private static extern int NetLocalGroupAddMembers(string server, string group, int level, ref IntPtr sid, int count);
        [DllImport("netapi32.dll")]
        private static extern int NetApiBufferFree(IntPtr buffer);

        private static readonly string Preferences = @"Software\SSHDesk\Devices\" + Environment.MachineName;
        public static string Preferred()
        {
            try
            {
                using (RegistryKey k = Registry.CurrentUser.OpenSubKey(Preferences))
                {
                    var saved = k == null ? null : k.GetValue("User") as string;
                    if (Input.ValidName(saved) && Exists(saved)) return saved;
                }
            }
            catch (Exception) { }
            try
            {
                string current = Environment.UserName;
                if (Input.ValidName(current) && string.Equals(Environment.UserDomainName,Environment.MachineName,
                    StringComparison.OrdinalIgnoreCase) && Exists(current)) return current;
            }
            catch (Exception) { }
            return "";
        }
        public static string Remember(string user)
        {
            try
            {
                using (RegistryKey k = Registry.CurrentUser.CreateSubKey(Preferences))
                    k.SetValue("User", user, RegistryValueKind.String);
                return "";
            }
            catch (Exception) { return "Settings saved, but Windows could not remember the username on this PC."; }
        }

        private static void CheckCode(int code)
        {
            if (code == 0) return;
            string message;
            switch (code)
            {
                case 5: message = "Windows denied the account change. Check local permissions and policy."; break;
                case 86: case 1326: case 2203: message = "Incorrect Windows password. Enter the current password instead of a PIN."; break;
                case 1325: case 2244: case 2245: case 2246: message = "Windows rejected the new password. Check password length, complexity, history and minimum age."; break;
                case 2221: message = "That Windows account does not exist on this PC."; break;
                case 2223: case 2224: case 1379: message = "That name is taken. Choose a different name or select Existing account."; break;
                default: message = new Win32Exception(code).Message; break;
            }
            throw new InvalidOperationException(message + "  (" + code + ")");
        }

        public static bool Exists(string user)
        {
            IntPtr buffer;
            int code = NetUserGetInfo(null, user, 23, out buffer);
            if (code == 2221) return false;
            CheckCode(code);
            try
            {
                User23 info = (User23)Marshal.PtrToStructure(buffer, typeof(User23));
                if ((Marshal.PtrToStringUni(info.Comment)??"").StartsWith(ManagedPrefix,StringComparison.Ordinal))
                    throw new InvalidOperationException("Select this dedicated administrator in SSH accounts.");
                if ((info.Flags & 0x12) != 0) throw new InvalidOperationException("This account is disabled or locked. Choose a different local account.");
                return true;
            }
            finally { NetApiBufferFree(buffer); }
        }

        public static void Validate(Change change)
        {
            if (IsDomainController())
                throw new InvalidOperationException("SSH Desk manages local accounts. Account changes are unavailable on domain controllers.");
            bool exists = Exists(change.User);
            if (exists && change.Create) throw new InvalidOperationException("That name is taken. Choose a different name or select Existing account.");
            if (!exists && !change.Create) throw new InvalidOperationException("This PC has no local account with that name. Select New account to create one.");
            if (change.AccessUser!=null) change.CheckAccessUser(Users());
            if (change.Admin!=null) change.CheckAdmin(Administrators());
        }

        // Commit the account change only after the listener and firewall have been verified.
        // Never reset an existing password. Windows verifies the old password itself.
        public static string Commit(Change change)
        {
            // If membership changed while the service was restarting, roll back the SSH edits.
            if (change.AccessUser!=null) { change.CheckAccessUser(Users()); return ""; }
            if (change.Admin!=null) { change.CheckAdmin(Administrators()); return ""; }
            if (!change.ChangePassword && !change.Create) return "";
            IntPtr next = IntPtr.Zero, previous = IntPtr.Zero;
            try
            {
                next = Marshal.SecureStringToGlobalAllocUnicode(change.Next);
                if (!change.Create)
                {
                    previous = Marshal.SecureStringToGlobalAllocUnicode(change.Old);
                    CheckCode(NetUserChangePassword(Environment.MachineName, change.User, previous, next));
                    return "";
                }

                var users = new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null);
                string fullName = users.Translate(typeof(NTAccount)).Value;
                string group = fullName.Substring(fullName.LastIndexOf('\\') + 1);
                DedicatedFiles.EnsureRoot();
                string id=Guid.NewGuid().ToString("N");
                var info = new User1
                {
                    Name = change.User, Password = next, Privilege = 1, Flags = 0x0201,
                    Comment = StandardPrefix+id
                };
                int parameter;
                CheckCode(NetUserAdd(null, 1, ref info, out parameter));
                string warning="";
                // Use the local SID rather than a domain-qualified name, including on localized Windows.
                try
                {
                    IntPtr data;
                    CheckCode(NetUserGetInfo(null, change.User, 23, out data));
                    try
                    {
                        var local = (User23)Marshal.PtrToStructure(data, typeof(User23));
                        if (Marshal.PtrToStringUni(local.Comment)!=info.Comment)
                            throw new InvalidOperationException("The newly created Windows account changed.");
                        IntPtr sid = local.Sid;
                        try {RecordStandard(change.User,new SecurityIdentifier(sid).Value,id);}
                        catch (Exception ex) {warning="Account created, but deletion in SSH Desk is unavailable. "+ex.Message;}
                        int result = NetLocalGroupAddMembers(null, group, 0, ref sid, 1);
                        if (result != 1378) CheckCode(result);
                    }
                    finally { NetApiBufferFree(data); }
                }
                catch (Exception e)
                {
                    return "Windows created the account but could not confirm Users group membership. Check the account on this PC.\n" + e.Message+"\n"+warning;
                }
                return warning;
            }
            finally
            {
                if (next != IntPtr.Zero) Marshal.ZeroFreeGlobalAllocUnicode(next);
                if (previous != IntPtr.Zero) Marshal.ZeroFreeGlobalAllocUnicode(previous);
            }
        }
    }
}
