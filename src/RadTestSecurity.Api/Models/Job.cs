namespace RadTestSecurity.Api.Models;

public enum TipoJob { Check, Dast, Carga, Validacao, SqliLab, Arquivos, Varredura, Recon, Exploracao }

public enum StatusJob { Aguardando, Rodando, Concluido, Erro, Inconclusivo, Cancelado }

/// <summary>Reserva de um job: o lease garante que, se o worker morrer, o reaper devolve à fila.</summary>
public sealed record JobReserva(long Id, TipoJob Tipo, int? AlvoId, long? RunId, string? Payload, byte Tentativas);
