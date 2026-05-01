Set objShell = CreateObject("WScript.Shell")
strPythonPath = "C:\Users\hirba\.local\bin\python3.14.exe"
strScriptPath = CreateObject("Scripting.FileSystemObject").GetParentFolderName(WScript.ScriptFullName) & "\userpass_db.py"
objShell.Run strPythonPath & " """ & strScriptPath & """", 0, False
