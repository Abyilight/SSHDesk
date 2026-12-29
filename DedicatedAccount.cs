using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security;
using System.Security.Cryptography;
using System.Security.Principal;

namespace SSHDesk
{
    internal static partial class Accounts
    {
        internal const string ManagedPrefix = "SSH Desk dedicated administrator / ";
        private const uint DisabledFlag=2;
        private static readonly string[] Denied = {
            "SeDenyInteractiveLogonRight", "SeDenyRemoteInteractiveLogonRight",
            "SeDenyServiceLogonRight", "SeDenyBatchLogonRight"
        };

        [StructLayout(LayoutKind.Sequential)]
        private struct ObjectAttributes
        {
            public uint Length;
            public IntPtr Root, Name;
            public uint Attributes;
            public IntPtr Security, Quality;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct LsaString
        {
            public ushort Length, MaximumLength;
            public IntPtr Buffer;
        }

        [DllImport("advapi32.dll")]
        private static extern uint LsaOpenPolicy(IntPtr server, ref ObjectAttributes attributes, uint access, out IntPtr policy);
        [DllImport("advapi32.dll")]
        private static extern uint LsaAddAccountRights(IntPtr policy, byte[] sid, LsaString[] rights, uint count);
        [DllImport("advapi32.dll")]
        private static extern uint LsaEnumerateAccountRights(IntPtr policy, byte[] sid, out IntPtr buffer, out uint count);
        [DllImport("advapi32.dll")]
        private static extern uint LsaRemoveAccountRights(IntPtr policy, byte[] sid, byte all, LsaString[] rights, uint count);
        [DllImport("advapi32.dll")]
        private static extern uint LsaNtStatusToWinError(uint status);
        [DllImport("advapi32.dll")]
        private static extern uint LsaFreeMemory(IntPtr buffer);
        [DllImport("advapi32.dll")]
        private static extern uint LsaClose(IntPtr policy);

        [DllImport("netapi32.dll",CharSet=CharSet.Unicode)]
        private static extern int NetUserSetInfo(string server,string name,int level,ref uint flags,out int error);
        [DllImport("netapi32.dll",CharSet=CharSet.Unicode)]
        private static extern int NetUserDel(string server,string user);

        private static void PolicyResult(uint code)
        {
            if (code!=0) throw new InvalidOperationException("Windows could not apply the sign-in restrictions. "+
                new Win32Exception((int)LsaNtStatusToWinError(code)).Message);
        }

        internal static bool Restricted(IEnumerable<string> rights)
        {
            return Denied.All(r=>rights.Contains(r,StringComparer.OrdinalIgnoreCase));
        }

        private static void Policy(DedicatedProfile p, bool add, bool remove)
        {
            var sid=new SecurityIdentifier(p.Sid);
            byte[] data=new byte[sid.BinaryLength];
            sid.GetBinaryForm(data,0);
            IntPtr policy=IntPtr.Zero, result=IntPtr.Zero;
            var attributes=new ObjectAttributes {Length=(uint)Marshal.SizeOf(typeof(ObjectAttributes))};
            var req=new LsaString[Denied.Length];
            try
            {
                const uint lookup=0x800, create=0x10;
                PolicyResult(LsaOpenPolicy(IntPtr.Zero,ref attributes,add ? lookup|create : lookup,out policy));
                if (add || remove)
                {
                    for (int i=0;i<req.Length;i++)
                    {
                        req[i].Buffer=Marshal.StringToHGlobalUni(Denied[i]);
                        req[i].Length=(ushort)(Denied[i].Length*2);
                        req[i].MaximumLength=(ushort)(req[i].Length+2);
                    }
                    if (remove)
                    {
                        uint rc=LsaRemoveAccountRights(policy,data,0,req,(uint)req.Length);
                        if (rc!=0xc0000034) PolicyResult(rc);
                        return;
                    }
                    PolicyResult(LsaAddAccountRights(policy,data,req,(uint)req.Length));
                }
                uint count;
                PolicyResult(LsaEnumerateAccountRights(policy,data,out result,out count));
                var found=new List<string>();
                for (int i=0;i<count;i++)
                {
                    var word=(LsaString)Marshal.PtrToStructure(IntPtr.Add(result,i*Marshal.SizeOf(typeof(LsaString))),typeof(LsaString));
                    found.Add(Marshal.PtrToStringUni(word.Buffer,word.Length/2));
                }
                if (!Restricted(found)) throw new InvalidOperationException("The dedicated Windows sign-in restrictions are incomplete. Access remains off.");
            }
            finally
            {
                if (result!=IntPtr.Zero) LsaFreeMemory(result);
                if (policy!=IntPtr.Zero) LsaClose(policy);
                foreach (var name in req) if (name.Buffer!=IntPtr.Zero) Marshal.FreeHGlobal(name.Buffer);
            }
        }

        internal static bool Owned(DedicatedProfile p,string sid,string comment)
        {
            return p!=null && !string.IsNullOrEmpty(p.Sid) && sid==p.Sid && comment==ManagedPrefix+p.Id;
        }

        // Never identify a managed account by username alone. The SID and the
        // random creation marker must both match before modifying the account.
        internal static uint InspectDedicated(DedicatedProfile p,bool capture=false)
        {
            if (IsDomainController()) throw new InvalidOperationException("Dedicated accounts require a local Windows user database.");
            p.Validate(!capture);
            IntPtr data;
            CheckCode(NetUserGetInfo(null,p.Name,23,out data));
            try
            {
                var info=(User23)Marshal.PtrToStructure(data,typeof(User23));
                string sid=new SecurityIdentifier(info.Sid).Value;
                string comment=Marshal.PtrToStringUni(info.Comment);
                if (capture && p.Sid==null && comment==ManagedPrefix+p.Id && (info.Flags&DisabledFlag)!=0)
                    p.Sid=sid;
                if (!Owned(p,sid,comment)) throw new InvalidOperationException("The Windows account identity has changed. SSH Desk will not modify it.");
                return info.Flags;
            }
            finally {NetApiBufferFree(data);}
        }

        internal static void CreateDisabled(DedicatedProfile p)
        {
            p.Validate(false);
            if (p.Sid!=null || IsDomainController()) throw new InvalidOperationException("A new local account is required.");
            if (Exists(p.Name)) throw new InvalidOperationException("That account already exists. Choose a new name. Existing accounts are never promoted.");
            // The SSH password never goes to Windows. Generate an unrelated
            // high-entropy SAM password and discard it immediately after creation.
            byte[] entropy=DedicatedProfile.Random(60);
            const string chars="abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_";
            using (var secret=new SecureString())
            {
                foreach(char c in "Aa1!") secret.AppendChar(c);
                foreach(byte b in entropy) secret.AppendChar(chars[b&63]);
                Array.Clear(entropy,0,entropy.Length);
                var info=new User1{Name=p.Name,Privilege=1,Flags=0x0201|DisabledFlag,
                    Comment=ManagedPrefix+p.Id,Password=Marshal.SecureStringToGlobalAllocUnicode(secret)};
                try {int parameter; CheckCode(NetUserAdd(null,1,ref info,out parameter));}
                finally {Marshal.ZeroFreeGlobalAllocUnicode(info.Password);}
            }
            InspectDedicated(p,true);
        }

        internal static void GrantDedicated(DedicatedProfile p)
        {
            if ((InspectDedicated(p)&DisabledFlag)==0) throw new InvalidOperationException("Account was enabled outside SSH Desk. Review it in Windows.");
            Policy(p,true,false);
            var localAdmins=new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid,null);
            string group=localAdmins.Translate(typeof(NTAccount)).Value;
            group=group.Substring(group.LastIndexOf('\\')+1);
            var sid=new SecurityIdentifier(p.Sid);
            var bytes=new byte[sid.BinaryLength];
            sid.GetBinaryForm(bytes,0);
            if ((InspectDedicated(p)&DisabledFlag)==0) throw new InvalidOperationException("Unexpected account state.");
            IntPtr buffer=Marshal.AllocHGlobal(bytes.Length);
            try
            {
                Marshal.Copy(bytes,0,buffer,bytes.Length);
                CheckCode(NetLocalGroupAddMembers(null,group,0,ref buffer,1));
            }
            finally {Marshal.FreeHGlobal(buffer);}
            VerifyDedicated(p,false);
        }

        internal static void VerifyDedicated(DedicatedProfile p,bool enabled)
        {
            uint flags=InspectDedicated(p);
            if (((flags&DisabledFlag)==0)!=enabled || (flags&0x800030)!=0 || !AdministratorSids().Contains(p.Sid))
                throw new InvalidOperationException("The dedicated account status or administrator membership changed. Check the account in Windows.");
            Policy(p,false,false);
        }

        internal static void SetDedicated(DedicatedProfile p,bool enable)
        {
            if (enable) VerifyDedicated(p,false);
            uint flags=InspectDedicated(p);
            uint updated=enable ? flags&~DisabledFlag : flags|DisabledFlag;
            if (flags!=updated)
            {
                int error;
                CheckCode(NetUserSetInfo(null,p.Name,1008,ref updated,out error));
            }
            if (enable) VerifyDedicated(p,true);
            else if ((InspectDedicated(p)&DisabledFlag)==0) throw new InvalidOperationException("Windows did not disable the account. Review it immediately.");
        }

        internal static void RemoveDedicated(DedicatedProfile p)
        {
            SetDedicated(p,false);
            Policy(p,false,true);
            if ((InspectDedicated(p)&DisabledFlag)==0) throw new InvalidOperationException("The account was re-enabled externally. Deletion stopped.");
            CheckCode(NetUserDel(null,p.Name));
        }
    }
}
