import { Box, Chip, alpha, lighten, useTheme } from '@mui/material';
import CheckCircleIcon from '@mui/icons-material/CheckCircle';
import WarningAmberIcon from '@mui/icons-material/WarningAmber';
import ErrorIcon from '@mui/icons-material/Error';
import InfoIcon from '@mui/icons-material/Info';
import PauseCircleIcon from '@mui/icons-material/PauseCircle';

type StatusType = 'Passou' | 'Aviso' | 'Falhou' | 'Info' | 'Pulado' |
  'Concluido' | 'Rodando' | 'Aguardando' | 'Erro' | 'Cancelado' | 'Abortado';

interface StatusBubbleProps {
  status: StatusType | string;
  size?: 'small' | 'medium';
  showIcon?: boolean;
}

const statusConfig: Record<string, { color: string; bg: string; icon: React.ReactNode; label: string }> = {
  Passou:    { color: '#0B8F6E', bg: '#E6F7F3', icon: <CheckCircleIcon sx={{ fontSize: 14 }} />, label: 'Passou' },
  Concluido: { color: '#0B8F6E', bg: '#E6F7F3', icon: <CheckCircleIcon sx={{ fontSize: 14 }} />, label: 'Concluído' },
  Aviso:     { color: '#C47D00', bg: '#FFF8E6', icon: <WarningAmberIcon sx={{ fontSize: 14 }} />, label: 'Aviso' },
  Rodando:   { color: '#0277BD', bg: '#E6F2FF', icon: <InfoIcon sx={{ fontSize: 14 }} />,         label: 'Rodando' },
  Aguardando:{ color: '#4A5568', bg: '#F0F4F8', icon: <PauseCircleIcon sx={{ fontSize: 14 }} />,  label: 'Aguardando' },
  Falhou:    { color: '#C62828', bg: '#FFEBEB', icon: <ErrorIcon sx={{ fontSize: 14 }} />,        label: 'Falhou' },
  Erro:      { color: '#C62828', bg: '#FFEBEB', icon: <ErrorIcon sx={{ fontSize: 14 }} />,        label: 'Erro' },
  Cancelado: { color: '#4A5568', bg: '#F0F4F8', icon: <PauseCircleIcon sx={{ fontSize: 14 }} />,  label: 'Cancelado' },
  Abortado:  { color: '#8D522B', bg: '#FFF0E6', icon: <WarningAmberIcon sx={{ fontSize: 14 }} />, label: 'Abortado' },
  Pulado:    { color: '#4A5568', bg: '#F0F4F8', icon: <InfoIcon sx={{ fontSize: 14 }} />,         label: 'Pulado' },
  Info:      { color: '#0277BD', bg: '#E6F2FF', icon: <InfoIcon sx={{ fontSize: 14 }} />,         label: 'Info' },
  NaoAplicavel: { color: '#4A5568', bg: '#F0F4F8', icon: <InfoIcon sx={{ fontSize: 14 }} />,     label: 'Não se aplica' },
  Incompleto: { color: '#C47D00', bg: '#FFF8E6', icon: <WarningAmberIcon sx={{ fontSize: 14 }} />, label: 'Incompleto' },
  Pulada:    { color: '#4A5568', bg: '#F0F4F8', icon: <InfoIcon sx={{ fontSize: 14 }} />,         label: 'Pulada' },
  Pendente:  { color: '#4A5568', bg: '#F0F4F8', icon: <PauseCircleIcon sx={{ fontSize: 14 }} />,  label: 'Pendente' },
  // Severidades DAST
  Critical:  { color: '#FFFFFF', bg: '#7B1FA2', icon: <ErrorIcon sx={{ fontSize: 14 }} />,        label: 'Critical' },
  High:      { color: '#FFFFFF', bg: '#C62828', icon: <ErrorIcon sx={{ fontSize: 14 }} />,        label: 'High' },
  Medium:    { color: '#FFFFFF', bg: '#C47D00', icon: <WarningAmberIcon sx={{ fontSize: 14 }} />, label: 'Medium' },
  Low:       { color: '#FFFFFF', bg: '#0B8F6E', icon: <InfoIcon sx={{ fontSize: 14 }} />,         label: 'Low' },
};

export function StatusBubble({ status, size = 'small', showIcon = true }: StatusBubbleProps) {
  const base = statusConfig[status] ?? statusConfig['Info'];
  const escuro = useTheme().palette.mode === 'dark';
  // No tema Kali o fundo pastel claro some no preto: vira um fundo translúcido da própria cor.
  const cfg = !escuro ? base
    : base.color === '#FFFFFF' ? { ...base, bg: alpha(base.bg, 0.72) }
    : { ...base, color: lighten(base.color, 0.35), bg: alpha(base.color, 0.16) };
  return (
    <Chip
      label={cfg.label}
      icon={showIcon ? <Box sx={{ color: `${cfg.color} !important`, display: 'flex' }}>{cfg.icon}</Box> : undefined}
      size={size}
      sx={{
        backgroundColor: cfg.bg,
        color: cfg.color,
        fontWeight: 700,
        fontSize: size === 'small' ? 11 : 13,
        height: size === 'small' ? 24 : 28,
        border: `1px solid ${cfg.color}22`,
        '& .MuiChip-icon': { color: cfg.color },
      }}
    />
  );
}
