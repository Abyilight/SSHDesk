using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Win32;

namespace SSHDesk
{
    // New standard users have both a random SAM marker and a protected local
    // receipt. A matching display name, saved preference or SSH rule is not proof.
    internal static partial class Accounts
    {
        internal const string StandardLabel="Standard local account created with SSH Desk";
        internal const string StandardPrefix=StandardLabel+" / ";

        internal static bool StandardSid(string sid)
        {
            // Exclude well-known SIDs and built-in local accounts, even if renamed.
            return Regex.IsMatch(sid??"",@"\AS-1-5-21-[0-9]+-[0-9]+-[0-9]+-[1-9][0-9]{3,9}\z");
        }

        private static string ReceiptPath(string sid)
        {
            if (!StandardSid(sid)) throw new InvalidOperationException("Unexpected Windows account identifier.");
            return Path.Combine(DedicatedFiles.Root,"standard-"+sid+".txt");
        }

        internal static string Receipt(string name,string sid,string id)
        {
            return "SSHDesk/standard/1\n"+sid+"\n"+name+"\n"+id;
        }

        // null = unmanaged, empty = pre-1.5.1 (description only), otherwise
        // the specific creation ID. Never downgrade a mismatched receipt.
        internal static string CreationId(string name,string sid,string comment,string receipt)
        {
            if (!Input.ValidName(name) || !StandardSid(sid)) return null;
            if (comment==StandardLabel && receipt==null) return "";
            if (comment==null || !comment.StartsWith(StandardPrefix,StringComparison.Ordinal)) return null;
            string id=comment.Substring(StandardPrefix.Length);
            return Regex.IsMatch(id,@"\A[a-f0-9]{32}\z") && receipt==Receipt(name,sid,id) ? id : null;
        }

        private static string ReadCreationId(string name,string sid,string comment)
        {
            if (comment==null || !comment.StartsWith(StandardLabel,StringComparison.Ordinal) || !StandardSid(sid))
                return null;
            string path=ReceiptPath(sid);
            try
            {
                DedicatedFiles.Trusted(DedicatedFiles.Root,true,false);
                DedicatedFiles.Trusted(path,false,true);
                if (new FileInfo(path).Length>1024) return null;
                return CreationId(name,sid,comment,File.ReadAllText(path));
            }
            catch (FileNotFoundException) {return CreationId(name,sid,comment,null);}
            catch (DirectoryNotFoundException) {return CreationId(name,sid,comment,null);}
            catch (IOException) {return null;}
            catch (UnauthorizedAccessException) {return null;}
        }

        private static void RecordStandard(string name,string sid,string id)
        {
            string path=ReceiptPath(sid);
            DedicatedFiles.WriteNew(path,Encoding.UTF8.GetBytes(Receipt(name,sid,id)));
            if (ReadCreationId(name,sid,StandardPrefix+id)!=id)
                throw new IOException("Could not verify the local account record.");
        }

        internal static void CheckStandard(LocalUser selected,IEnumerable<LocalUser> users)
        {
            if (selected==null || !selected.CanDelete || !users.Any(u=>u.CanDelete && u.Name==selected.Name &&
                u.Sid==selected.Sid && u.Creation==selected.Creation))
                throw new InvalidOperationException("The account identity, role or creation record changed. Refresh and check the selected account.");
        }

        internal static void CheckIdle(LocalUser selected,string caller,bool loaded,IEnumerable<SshSession> sessions)
        {
            if (selected.Sid==caller) throw new InvalidOperationException("You cannot delete the account running SSH Desk.");
            string local=Environment.MachineName+"\\"+selected.Name;
            if (sessions.Any(s=>!s.Dedicated && (selected.Matches(s.User) ||
                string.Equals(local,s.User,StringComparison.OrdinalIgnoreCase) ||
                string.Equals(@".\"+selected.Name,s.User,StringComparison.OrdinalIgnoreCase))))
                throw new InvalidOperationException("Disconnect this user's SSH connections in Connections before deleting the account.");
            if (loaded) throw new InvalidOperationException("This Windows profile is in use. Sign out the user and close any remaining sessions first.");
        }

        internal static string RemoveStandard(LocalUser selected)
        {
            if (IsDomainController() || selected==null || !selected.CanDelete)
                throw new InvalidOperationException("Only standard local users created with SSH Desk can be deleted here.");
            var sessions=Listeners.NativeSessions(new SshSession[0]);
            using (var caller=WindowsIdentity.GetCurrent())
            using (var profile=Registry.Users.OpenSubKey(selected.Sid))
                CheckIdle(selected,caller.User.Value,profile!=null,sessions);

            // Re-read this exact SAM identity immediately before its name-based removal.
            var admins=AdministratorSids();
            IntPtr data;
            CheckCode(NetUserGetInfo(null,selected.Name,23,out data));
            try
            {
                var info=(User23)Marshal.PtrToStructure(data,typeof(User23));
                var current=DescribeUser(Marshal.PtrToStringUni(info.Name),info,admins);
                if (current==null) throw new InvalidOperationException("This is not a managed standard account.");
                CheckStandard(selected,new[]{current});
                CheckCode(NetUserDel(null,selected.Name));
            }
            finally { NetApiBufferFree(data); }

            var warnings=new List<string>();
            if (selected.Creation!="")
            {
                try {File.Delete(ReceiptPath(selected.Sid));}
                catch (Exception ex) {warnings.Add("Could not remove the local creation record. "+ex.Message);}
            }
            try
            {
                using (var key=Registry.CurrentUser.OpenSubKey(Preferences,true))
                    if (key!=null && selected.Matches(key.GetValue("User") as string)) key.DeleteValue("User",false);
            }
            catch (Exception ex) {warnings.Add("Could not clear the saved username. "+ex.Message);}
            return string.Join("\n",warnings);
        }
    }
}
