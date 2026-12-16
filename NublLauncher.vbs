Set shell = CreateObject("WScript.Shell")
scriptDirectory = CreateObject("Scripting.FileSystemObject").GetParentFolderName(WScript.ScriptFullName)
exitCode = shell.Run(Chr(34) & scriptDirectory & "\NublLauncher.bat" & Chr(34), 0, True)
If exitCode <> 0 Then
    logPath = shell.ExpandEnvironmentStrings("%LOCALAPPDATA%") & "\Nubl\launcher.log"
    MsgBox "Nubl could not start. Check the startup details here:" & vbCrLf & logPath, vbExclamation, "Nubl"
End If
