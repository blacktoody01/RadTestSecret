import { Box, Typography, useTheme, CircularProgress, lighten } from '@mui/material';
import SecurityIcon from '@mui/icons-material/Security';
import SpeedIcon from '@mui/icons-material/Speed';

interface ScoreGaugeProps {
  score: number | null | undefined;
  tipo: 'seguranca' | 'performance';
  size?: number;
}

export function ScoreGauge({ score, tipo, size = 120 }: ScoreGaugeProps) {
  const theme = useTheme();
  const base = score == null ? '#94A3B8'
    : score >= 80 ? '#0B8F6E'
    : score >= 60 ? '#C47D00'
    : '#C62828';
  const cor = theme.palette.mode === 'dark' ? lighten(base, 0.35) : base;

  const label = tipo === 'seguranca' ? 'Segurança' : 'Performance';
  const Icon  = tipo === 'seguranca' ? SecurityIcon : SpeedIcon;

  return (
    <Box sx={{
      display: 'flex', flexDirection: 'column', alignItems: 'center', gap: 1,
    }}>
      <Box sx={{ position: 'relative', display: 'inline-flex' }}>
        {/* Background circle */}
        <CircularProgress
          variant="determinate"
          value={100}
          size={size}
          thickness={6}
          sx={{ color: theme.palette.mode === 'dark' ? 'rgba(255,255,255,0.08)' : 'rgba(0,0,0,0.06)' }}
        />
        {/* Score circle */}
        <CircularProgress
          variant="determinate"
          value={score ?? 0}
          size={size}
          thickness={6}
          sx={{
            color: cor,
            position: 'absolute',
            top: 0, left: 0,
            filter: `drop-shadow(0 0 8px ${cor}66)`,
            transition: 'all 0.6s ease',
          }}
        />
        <Box sx={{
          position: 'absolute', top: 0, left: 0, bottom: 0, right: 0,
          display: 'flex', flexDirection: 'column',
          alignItems: 'center', justifyContent: 'center',
          gap: 0.25,
        }}>
          <Icon sx={{ fontSize: size * 0.2, color: cor }} />
          <Typography sx={{ fontSize: size * 0.22, fontWeight: 800, color: cor, lineHeight: 1 }}>
            {score ?? '—'}
          </Typography>
        </Box>
      </Box>
      <Typography variant="caption" sx={{ fontWeight: 600, color: 'text.secondary', fontSize: 12 }}>
        {label}
      </Typography>
    </Box>
  );
}
