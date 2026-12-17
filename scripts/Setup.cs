using System;
using System.IO;
using System.IO.Compression;
using System.Collections.Generic;
using System.Diagnostics;
using System.Reflection;
using System.Security.Cryptography;
[assembly:AssemblyVersion("1.0.66.0")]
[assembly:AssemblyTitle("SecureWork AI per-user setup")]
class Setup {
  const string App="SecureWork_AI.exe";
  static string root, menu, desktop;
  static void Local(string path) {
    for(var p=new DirectoryInfo(path);p!=null;p=p.Parent)
      if ((p.Exists || File.Exists(p.FullName)) && (File.GetAttributes(p.FullName)&FileAttributes.ReparsePoint)!=0)
        throw new IOException("Linked path rejected");
  }
  static string Member(string folder,string name) {
    var path=Path.GetFullPath(Path.Combine(folder,name));
    if(!path.StartsWith(folder+Path.DirectorySeparatorChar,StringComparison.OrdinalIgnoreCase) || name.Contains(":"))
      throw new InvalidDataException();
    Local(path);
    return path;
  }
  static void Shortcut(string file,bool create) {
    Local(file);
    dynamic shell=Activator.CreateInstance(Type.GetTypeFromProgID("WScript.Shell"));
    dynamic link=shell.CreateShortcut(file);
    string exe=Path.Combine(root,App);
    if(create) {
      if(File.Exists(file)) throw new IOException("Shortcut already exists");
      link.TargetPath=exe;link.WorkingDirectory=root;link.IconLocation=exe+",0";link.Save();
    } else if(File.Exists(file) && link.TargetPath==exe) File.Delete(file);
  }
  static void Install(ZipArchive zip,bool addDesktop) {
    Local(root);
    if(Directory.Exists(root) || File.Exists(root)) throw new IOException("Already installed");
    if(File.Exists(menu) || (addDesktop && File.Exists(desktop))) throw new IOException("Existing shortcut");
    string stage=Path.Combine(Path.GetDirectoryName(root),"sw-"+Guid.NewGuid().ToString("N").Substring(0,12));
    foreach(var e in zip.Entries) {
      if(Math.Max(root.Length,stage.Length)+e.FullName.Length>245)
        throw new PathTooLongException("Path too long. Use the Windows ZIP in a short local folder.");
    }
    Directory.CreateDirectory(stage);
    foreach(var entry in zip.Entries) {
      string target=Member(stage,entry.FullName);
      Directory.CreateDirectory(Path.GetDirectoryName(target));
      using(var input=entry.Open()) using(var output=new FileStream(target,FileMode.CreateNew)) input.CopyTo(output);
    }
    Directory.Move(stage,root);
    Shortcut(menu,true);
    if(addDesktop) Shortcut(desktop,true);
  }
  static string Digest(Stream input) {
    using(var sha=SHA256.Create()) return Convert.ToBase64String(sha.ComputeHash(input));
  }
  static void Remove(ZipArchive zip) {
    Local(root);
    var folders=new HashSet<string>();
    foreach(var entry in zip.Entries) {
      string path=Member(root,entry.FullName);
      if(!File.Exists(path))continue;
      using(var orig=entry.Open()) using(var installed=File.OpenRead(path))
        if(Digest(orig)!=Digest(installed)) continue;
      File.Delete(path);
      for(var p=Directory.GetParent(path);p!=null && p.FullName!=root;p=p.Parent) folders.Add(p.FullName);
    }
    var dirs=new List<string>(folders);
    dirs.Sort((x,y)=>y.Length.CompareTo(x.Length));
    foreach(var dir in dirs)if(Directory.GetFileSystemEntries(dir).Length==0)Directory.Delete(dir);
    Shortcut(menu,false);Shortcut(desktop,false);
    if(Directory.Exists(root) && Directory.GetFileSystemEntries(root).Length==0)Directory.Delete(root);
  }
  static int Main(string[] args) {
    try {
      bool verify=args.Length==1 && args[0]=="--verify";
      if(args.Length>0 && !verify)return 2;
      string tmp=Path.Combine(Path.GetTempPath(),"sw-"+Guid.NewGuid().ToString("N").Substring(0,12));
      if(verify) Directory.CreateDirectory(tmp);
      root=Path.Combine(verify?tmp:Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                        "Programs","SecureWork AI");
      menu=Path.Combine(verify?tmp:Environment.GetFolderPath(Environment.SpecialFolder.Programs),"SecureWork AI.lnk");
      desktop=Path.Combine(verify?tmp:Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory),"SecureWork AI Desktop.lnk");
      using(var data=Assembly.GetExecutingAssembly().GetManifestResourceStream("payload"))
      using(var zip=new ZipArchive(data,ZipArchiveMode.Read)) {
        if(verify) {
          Install(zip,true);
          if(!File.Exists(menu)||!File.Exists(desktop))throw new IOException("Missing shortcut");
          try{Install(zip,true);return 4;}catch(IOException){}
          var start=new ProcessStartInfo(Path.Combine(root,App),"--verify");
          start.WorkingDirectory=root;start.UseShellExecute=false;
          using(var p=Process.Start(start)){p.WaitForExit();if(p.ExitCode!=0)return 5;}
          Remove(zip);
          if(Directory.Exists(root)||File.Exists(menu)||File.Exists(desktop))return 6;
          Directory.Delete(Path.Combine(tmp,"Programs"));Directory.Delete(tmp);
          Console.WriteLine("PASS isolated install, shortcuts, duplicate refusal, application and removal");
          return 0;
        }
        Console.WriteLine("SecureWork AI 1.0.66    "+root);
        if(Directory.Exists(root)) {
          Console.WriteLine("Close the app. Type UNINSTALL to remove unchanged files. Private data stays in LocalAppData.");
          if(Console.ReadLine()!="UNINSTALL")return 2;
          Remove(zip);
          Console.WriteLine("Uninstall complete. Changed files and private data are preserved.");
        } else {
          Console.WriteLine("Type INSTALL to install for this user and create a Start menu shortcut.");
          if(Console.ReadLine()!="INSTALL")return 2;
          Console.WriteLine("Type YES for an additional desktop shortcut.");
          Install(zip,Console.ReadLine()=="YES");
          Console.WriteLine("Installed. Open SecureWork AI from Start to provision your administrator.");
        }
      }
      return 0;
    } catch(Exception ex){Console.Error.WriteLine("Setup stopped. "+ex.GetType().Name+" "+ex.Message);return 1;}
  }
}
