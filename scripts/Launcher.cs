using System;
using System.Diagnostics;
using System.IO;
using System.Reflection;
[assembly: AssemblyVersion("1.0.66.0")]
[assembly: AssemblyTitle("SecureWork AI")]
class Launcher {
  static int Main(string[] args) {
    string root=AppDomain.CurrentDomain.BaseDirectory;
    string option=args.Length==0?"":args[0];
    if(args.Length>1 || Array.IndexOf(new string[]{"","--setup","--verify","--recover","--upgrade"},option)<0) return 2;
    var start=new ProcessStartInfo(Path.Combine(root,@"runtime\python.exe"), "-I -B desktop.py "+option);
    start.WorkingDirectory=root;
    start.UseShellExecute=false;
    using(var proc=Process.Start(start)) {proc.WaitForExit();return proc.ExitCode;}
  }
}
