namespace VectorOne.Processes;

public static class ProgramPath
{
    /// <summary>
    /// Returns the full path of a Windows program from its command line, or an empty string when
    /// the command line does not hold it. Used for programs that exited before they could be inspected.
    /// </summary>
    public static string FromCommandLine(string? commandLine, string programName)
    {
        var text = commandLine?.TrimStart() ?? string.Empty;
        var path = text.StartsWith('"') ? text[1..].Split('"')[0] : text.Split(' ', '\t')[0];
        if (programName.Length == 0 || path.Length < 4 || !char.IsAsciiLetter(path[0]) || path[1] != ':' || path[2] != '\\')
        {
            return string.Empty;
        }

        var fileName = path[(path.LastIndexOf('\\') + 1)..];
        if (!fileName.Contains('.'))
        {
            fileName += ".exe";
            path += ".exe";
        }
        // A program can be started with a misleading command line, so the name must agree with the kernel's.
        return fileName.Equals(programName, StringComparison.OrdinalIgnoreCase) ? path : string.Empty;
    }
}
