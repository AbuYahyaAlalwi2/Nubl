Set shell = CreateObject("WScript.Shell")
scriptDirectory = CreateObject("Scripting.FileSystemObject").GetParentFolderName(WScript.ScriptFullName)
shell.Run Chr(34) & scriptDirectory & "\تشغيل_نُبل_من_سطح_المكتب.bat" & Chr(34), 0, False
