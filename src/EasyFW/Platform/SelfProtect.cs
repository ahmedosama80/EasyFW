using System;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using EasyFW.Core;

namespace EasyFW.Platform
{
    /// <summary>
    /// Keeps other programs from terminating EasyFW. It puts a DACL on EasyFW's own process that denies
    /// PROCESS_TERMINATE (and the thread-injection rights a killer would use instead) to everyone, so
    /// Task Manager's "End task" and taskkill fail with Access Denied. EasyFW closes itself by returning
    /// from its own message loop, which never needs PROCESS_TERMINATE, so its Exit still works.
    ///
    /// This is user-mode hardening, not a kernel driver: it stops ordinary kills by the signed-in user,
    /// but a process running as SYSTEM, or an administrator who takes ownership of the process, can still
    /// terminate it. There is no way in user mode to intercept a force-kill and prompt before it happens.
    /// </summary>
    public static class SelfProtect
    {
        private const int PROCESS_TERMINATE = 0x0001;
        private const int PROCESS_CREATE_THREAD = 0x0002;
        private const int PROCESS_VM_WRITE = 0x0020;
        private const int PROCESS_ALL_ACCESS = 0x1FFFFF;
        private const int DACL_SECURITY_INFORMATION = 0x00000004;

        [DllImport("kernel32.dll")]
        private static extern IntPtr GetCurrentProcess();

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool SetKernelObjectSecurity(IntPtr handle, int securityInformation, byte[] securityDescriptor);

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool GetKernelObjectSecurity(IntPtr handle, int securityInformation, byte[] securityDescriptor, int length, out int lengthNeeded);

        private static byte[] _original;

        /// <summary>Denies other programs the right to terminate this process. Safe to call more than once.</summary>
        public static bool Harden()
        {
            try
            {
                CaptureOriginal();
                var everyone = new SecurityIdentifier(WellKnownSidType.WorldSid, null);
                var self = WindowsIdentity.GetCurrent().User ?? everyone;

                var dacl = new DiscretionaryAcl(false, false, 2);
                // Deny the kill rights to everyone first (DiscretionaryAcl keeps deny ACEs ahead of allow ones).
                dacl.AddAccess(AccessControlType.Deny, everyone, PROCESS_TERMINATE | PROCESS_CREATE_THREAD | PROCESS_VM_WRITE,
                    InheritanceFlags.None, PropagationFlags.None);
                // Let the running user keep every other right, so EasyFW and the OS carry on normally.
                dacl.AddAccess(AccessControlType.Allow, self, PROCESS_ALL_ACCESS, InheritanceFlags.None, PropagationFlags.None);

                return Apply(dacl);
            }
            catch (Exception ex)
            {
                Log.Write("Self-protect: could not harden the process: " + ex.Message);
                return false;
            }
        }

        /// <summary>Puts the process's original permissions back.</summary>
        public static bool Unharden()
        {
            try
            {
                if (_original == null) return true; // never hardened
                return SetKernelObjectSecurity(GetCurrentProcess(), DACL_SECURITY_INFORMATION, _original);
            }
            catch (Exception ex)
            {
                Log.Write("Self-protect: could not restore the process permissions: " + ex.Message);
                return false;
            }
        }

        private static bool Apply(DiscretionaryAcl dacl)
        {
            var sd = new CommonSecurityDescriptor(false, false, ControlFlags.DiscretionaryAclPresent, null, null, null, dacl);
            var bin = new byte[sd.BinaryLength];
            sd.GetBinaryForm(bin, 0);
            if (SetKernelObjectSecurity(GetCurrentProcess(), DACL_SECURITY_INFORMATION, bin)) return true;
            Log.Write("Self-protect: SetKernelObjectSecurity failed, error " + Marshal.GetLastWin32Error());
            return false;
        }

        private static void CaptureOriginal()
        {
            if (_original != null) return;
            GetKernelObjectSecurity(GetCurrentProcess(), DACL_SECURITY_INFORMATION, null, 0, out var needed);
            if (needed <= 0) return;
            var buffer = new byte[needed];
            if (GetKernelObjectSecurity(GetCurrentProcess(), DACL_SECURITY_INFORMATION, buffer, buffer.Length, out _))
                _original = buffer;
        }
    }
}
