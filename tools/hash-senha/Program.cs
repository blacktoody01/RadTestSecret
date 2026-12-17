var senha = args.Length > 0 ? args[0] : throw new ArgumentException("Uso: hash-senha <senha> [hash-para-verificar]");
var hashExistente = args.Length > 1 ? args[1] : null;
if (hashExistente != null)
{
    Console.WriteLine(BCrypt.Net.BCrypt.Verify(senha, hashExistente) ? "OK" : "INVALID");
    return;
}
Console.WriteLine(BCrypt.Net.BCrypt.HashPassword(senha));
