using System;
using System.Collections.Generic;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.Principal;
using Microsoft.Win32;

namespace SSHDesk
{
    internal sealed class LocalAdmin
    {
        public readonly string Name, Sid;
        public LocalAdmin(string name,string sid) { Name=name; Sid=sid; }
        public bool Matches(string name) { return string.Equals(Name,name,StringComparison.OrdinalIgnoreCase); }
        public override string ToString() { return Name; }

        // Paste inside a Windows SSH session. Only checks the effective token.
        public const string CheckCommand =
            "powershell.exe -NoLogo -NoProfile -Command \"([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)\"";
    }

    internal sealed class LocalUser
    {
        public readonly string Name, Sid;
        public readonly bool Admin, Unavailable;
        public readonly string Creation;
        public bool CanDelete {get{return !Admin && Creation!=null && Input.ValidName(Name) && Accounts.StandardSid(Sid);}}
        public LocalUser(string name,string sid,bool admin,string creation=null,bool unavailable=false)
        { Name=name; Sid=sid; Admin=admin; Creation=creation; Unavailable=unavailable; }
        public bool Matches(string name) { return string.Equals(Name,name,StringComparison.OrdinalIgnoreCase); }
    }

    internal static partial class Accounts
    {
        [DllImport("netapi32.dll",CharSet=CharSet.Unicode)]
        private static extern int NetLocalGroupGetMembers(string server,string group,int level,
            out IntPtr buffer,int length,out int count,out int total,ref UIntPtr resume);

        [DllImport("netapi32.dll",CharSet=CharSet.Unicode)]
        private static extern int NetUserEnum(string server,int level,int filter,
            out IntPtr buffer,int length,out int count,out int total,ref uint resume);

        private static bool IsDomainController()
        {
            var product=Registry.GetValue(@"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\ProductOptions",
                "ProductType",null) as string;
            if (string.IsNullOrEmpty(product)) throw new InvalidOperationException("Unable to verify the Windows server role.");
            return string.Equals(product,"LanmanNT",StringComparison.OrdinalIgnoreCase);
        }

        private static HashSet<string> AdministratorSids()
        {
            var result=new HashSet<string>(StringComparer.Ordinal);
            var builtin=new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid,null);
            string group=builtin.Translate(typeof(NTAccount)).Value;
            group=group.Substring(group.LastIndexOf('\\')+1);
            UIntPtr resume=UIntPtr.Zero;
            int code;
            do
            {
                IntPtr data;
                int count,total;
                // LOCALGROUP_MEMBERS_INFO_0 contains one SID pointer per member.
                code=NetLocalGroupGetMembers(null,group,0,out data,-1,out count,out total,ref resume);
                try
                {
                    if (code!=234 || count==0) CheckCode(code);
                    for (int i=0;i<count;i++)
                        result.Add(new SecurityIdentifier(Marshal.ReadIntPtr(data,i*IntPtr.Size)).Value);
                }
                finally { if (data!=IntPtr.Zero) NetApiBufferFree(data); }
            } while (code==234);
            return result;
        }

        internal static bool EligibleAdministrator(string name,string sid,uint flags,ISet<string> members)
        {
            const uint disabled=0x2, locked=0x10, expiredPassword=0x800000;
            return Input.ValidName(name) && !string.IsNullOrEmpty(sid) && members.Contains(sid) &&
                (flags & (disabled|locked|expiredPassword))==0;
        }

        // Intersect the local SAM users with direct members of the built-in Administrators
        // group. This excludes domain principals and works even if a local account was renamed.
        public static LocalAdmin[] Administrators()
        {
            return Users().Where(u=>u.Admin).Select(u=>new LocalAdmin(u.Name,u.Sid)).ToArray();
        }

        private static LocalUser DescribeUser(string name,User23 info,ISet<string> members)
        {
            string comment=Marshal.PtrToStringUni(info.Comment)??"";
            if (!Input.ValidName(name) || comment.StartsWith(ManagedPrefix,StringComparison.Ordinal) ||
                (info.Flags & 0x0200)==0) return null;
            string sid=new SecurityIdentifier(info.Sid).Value;
            bool unavailable=(info.Flags & (0x2|0x10|0x800000))!=0;
            string creation=members.Contains(sid) ? null : ReadCreationId(name,sid,comment);
            // A locked or disabled managed user is shown for removal only.
            if (unavailable && creation==null) return null;
            return new LocalUser(name,sid,EligibleAdministrator(name,sid,info.Flags,members),creation,unavailable);
        }

        public static LocalUser[] Users()
        {
            if (IsDomainController())
                throw new InvalidOperationException("Local administrator sign-in is unavailable on a domain controller.");
            var members=AdministratorSids();
            var users=new List<LocalUser>();
            uint resume=0;
            int code;
            do
            {
                IntPtr data;
                int count,total;
                const int normalUsers=2;
                code=NetUserEnum(null,0,normalUsers,out data,-1,out count,out total,ref resume);
                try
                {
                    if (code!=234 || count==0) CheckCode(code);
                    for (int i=0;i<count;i++)
                    {
                        string name=Marshal.PtrToStringUni(Marshal.ReadIntPtr(data,i*IntPtr.Size));
                        if (!Input.ValidName(name)) continue;
                        IntPtr details;
                        int status=NetUserGetInfo(null,name,23,out details);
                        try
                        {
                            if (status==2221) continue; // Account deleted during enumeration.
                            CheckCode(status);
                            var user=(User23)Marshal.PtrToStructure(details,typeof(User23));
                            var local=DescribeUser(name,user,members);
                            if (local!=null) users.Add(local);
                        }
                        finally { if (details!=IntPtr.Zero) NetApiBufferFree(details); }
                    }
                }
                finally { if (data!=IntPtr.Zero) NetApiBufferFree(data); }
            } while (code==234);
            return users.OrderBy(a=>a.Name,StringComparer.CurrentCultureIgnoreCase).ToArray();
        }
    }
}
