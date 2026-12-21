import {
  Box, Drawer, List, ListItemButton, ListItemIcon, ListItemText,
  Typography, Divider, Chip, Select, MenuItem, FormControl, alpha, useTheme,
} from '@mui/material';
import {
  Dashboard as DashboardIcon,
  Security as SecurityIcon,
  BugReport as BugReportIcon,
  Psychology as BrainIcon,
  TravelExplore as ExploreIcon,
  Speed as SpeedIcon,
  History as HistoryIcon,
  PlaylistAddCheck as PlaybookIcon,
  Settings as SettingsIcon,
  GpsFixed as TargetIcon,
  FiberManualRecord as DotIcon,
  Storage as SqlIcon,
  FindInPage as FileSearchIcon,
  RocketLaunch as RocketIcon,
  Terminal as TerminalIcon,
} from '@mui/icons-material';
import { useNavigate, useLocation } from 'react-router-dom';

interface SidebarProps {
  alvos: Array<{ id: number; nome: string; ambiente: string }>;
  alvoSelecionadoId: number | null;
  onAlvoChange: (id: number) => void;
}

const navItems = [
  { label: 'Live Ops',       icon: <TerminalIcon />,  path: '/live'       },
  { label: 'Visão Geral',    icon: <DashboardIcon />, path: '/'           },
  { label: 'Alvos',          icon: <TargetIcon />,    path: '/alvos'      },
  { label: 'Varredura Pré-Prod', icon: <RocketIcon />, path: '/varredura' },
  { label: 'Checagem Def.',  icon: <SecurityIcon />,  path: '/checkagem'  },
  { label: 'Ataque DAST',    icon: <BugReportIcon />, path: '/dast'       },
  { label: 'Validação Int.', icon: <BrainIcon />,     path: '/validacao'  },
  { label: 'SQLi Lab',       icon: <SqlIcon />,       path: '/sqli-lab'   },
  { label: 'Arq. Sensíveis', icon: <FileSearchIcon />, path: '/arquivos'  },
  { label: 'Prova no F12',   icon: <ExploreIcon />,   path: '/prova'      },
  { label: 'Carga & Stress', icon: <SpeedIcon />,     path: '/carga'      },
  { label: 'Histórico',      icon: <HistoryIcon />,   path: '/historico'  },
  { label: 'Playbooks',      icon: <PlaybookIcon />,  path: '/playbooks'  },
  { label: 'Configurações',  icon: <SettingsIcon />,  path: '/config'     },
];

const ambienteColor = (amb: string) =>
  amb === 'Cliente' ? '#C62828' : amb === 'Homolog' ? '#C47D00' : '#0B8F6E';

export function Sidebar({ alvos, alvoSelecionadoId, onAlvoChange }: SidebarProps) {
  const navigate = useNavigate();
  const location = useLocation();
  const kaliAtivo = useTheme().palette.mode === 'dark';
  const corAtivo = kaliAtivo ? '#367BF0' : 'rgba(255,255,255,0.6)';

  return (
    <Drawer variant="permanent" anchor="left">
      {/* Logo área */}
      <Box sx={{ px: 2.5, py: 3 }}>
        {/* RAD Logo mark */}
        <Box sx={{
          display: 'flex', alignItems: 'center', gap: 1.5, mb: 1,
        }}>
          <Box sx={{
            width: 40, height: 40, borderRadius: 2,
            background: 'linear-gradient(135deg, #FFFFFF22 0%, #FFFFFF44 100%)',
            border: '1.5px solid rgba(255,255,255,0.3)',
            display: 'flex', alignItems: 'center', justifyContent: 'center',
            backdropFilter: 'blur(4px)',
          }}>
            <SecurityIcon sx={{ color: '#FFFFFF', fontSize: 22 }} />
          </Box>
          <Box>
            <Typography variant="body2" sx={{ color: 'rgba(255,255,255,0.6)', fontSize: 10, fontWeight: 600, letterSpacing: 1.5, textTransform: 'uppercase' }}>
              RADINFO
            </Typography>
            <Typography variant="subtitle1" sx={{ color: '#FFFFFF', fontWeight: 700, lineHeight: 1, fontSize: 15 }}>
              RadTestSecurity
            </Typography>
          </Box>
        </Box>
        <Typography variant="caption" sx={{ color: 'rgba(255,255,255,0.5)', fontSize: 10, display: 'block', pl: 0.5 }}>
          Segurança e performance
        </Typography>
      </Box>

      <Divider sx={{ borderColor: 'rgba(255,255,255,0.1)', mx: 2 }} />

      {/* Seletor de alvo */}
      <Box sx={{ px: 2, py: 2 }}>
        <Typography variant="caption" sx={{ color: 'rgba(255,255,255,0.5)', fontWeight: 600, letterSpacing: 1, textTransform: 'uppercase', fontSize: 10, mb: 1, display: 'block' }}>
          Alvo ativo
        </Typography>
        <FormControl fullWidth size="small">
          <Select
            value={alvoSelecionadoId ?? ''}
            onChange={(e) => onAlvoChange(Number(e.target.value))}
            displayEmpty
            id="lkpAlvo"
            sx={{
              color: '#FFF',
              borderRadius: 2,
              '& .MuiOutlinedInput-notchedOutline': { borderColor: 'rgba(255,255,255,0.2)' },
              '&:hover .MuiOutlinedInput-notchedOutline': { borderColor: 'rgba(255,255,255,0.4)' },
              '& .MuiSvgIcon-root': { color: '#FFF' },
              background: 'rgba(255,255,255,0.08)',
              fontSize: 13,
            }}
          >
            <MenuItem value="" disabled>
              <em>Selecione um alvo...</em>
            </MenuItem>
            {alvos.map((alvo) => (
              <MenuItem key={alvo.id} value={alvo.id}>
                <Box sx={{ display: 'flex', alignItems: 'center', gap: 1, width: '100%' }}>
                  <DotIcon sx={{ fontSize: 10, color: ambienteColor(alvo.ambiente) }} />
                  <Typography variant="body2" sx={{ flex: 1, fontSize: 13 }}>{alvo.nome}</Typography>
                  <Chip label={alvo.ambiente} size="small" sx={{
                    height: 18, fontSize: 10, fontWeight: 700,
                    backgroundColor: alpha(ambienteColor(alvo.ambiente), 0.2),
                    color: ambienteColor(alvo.ambiente),
                  }} />
                </Box>
              </MenuItem>
            ))}
          </Select>
        </FormControl>
      </Box>

      <Divider sx={{ borderColor: 'rgba(255,255,255,0.1)', mx: 2, mb: 1 }} />

      {/* Navegação */}
      <List sx={{ px: 1.5, flex: 1 }}>
        {navItems.map((item) => {
          const ativo = location.pathname === item.path ||
            (item.path !== '/' && location.pathname.startsWith(item.path));
          return (
            <ListItemButton
              key={item.path}
              onClick={() => navigate(item.path)}
              sx={{
                mb: 0.5,
                py: 1,
                px: 1.5,
                backgroundColor: ativo ? (kaliAtivo ? 'rgba(54,123,240,0.16)' : 'rgba(255,255,255,0.15)') : 'transparent',
                borderRadius: kaliAtivo ? 0.5 : 2.5,
                '&:hover': { backgroundColor: 'rgba(255,255,255,0.1)' },
                transition: 'all 0.2s',
                ...(ativo && {
                  boxShadow: '0 2px 8px rgba(0,0,0,0.2)',
                  borderLeft: `3px solid ${corAtivo}`,
                }),
              }}
            >
              <ListItemIcon sx={{
                color: ativo ? '#FFFFFF' : 'rgba(255,255,255,0.6)',
                minWidth: 36,
                transition: 'color 0.2s',
              }}>
                {item.icon}
              </ListItemIcon>
              <ListItemText
                primary={item.label}
                slotProps={{
                  primary: {
                    sx: {
                      fontSize: 13.5,
                      fontWeight: ativo ? 700 : 500,
                      color: ativo ? '#FFFFFF' : 'rgba(255,255,255,0.75)',
                    },
                  },
                }}
              />
              {item.label === 'Live Ops' && (
                <Chip label="● LIVE" size="small" sx={{
                  height: 18, fontSize: 9, fontWeight: 700,
                  backgroundColor: alpha('#FF3B4F', 0.18),
                  color: '#FF3B4F',
                }} />
              )}
              {item.label === 'Ataque DAST' && (
                <Chip label="DAST" size="small" sx={{
                  height: 18, fontSize: 9, fontWeight: 700,
                  backgroundColor: alpha('#C62828', 0.3),
                  color: '#FF7070',
                }} />
              )}
              {item.label === 'SQLi Lab' && (
                <Chip label="LAB" size="small" sx={{
                  height: 18, fontSize: 9, fontWeight: 700,
                  backgroundColor: alpha('#E65100', 0.3),
                  color: '#FF9E40',
                }} />
              )}
            </ListItemButton>
          );
        })}
      </List>

      <Divider sx={{ borderColor: 'rgba(255,255,255,0.1)', mx: 2 }} />
      <Box sx={{ p: 2, textAlign: 'center' }}>
        <Typography variant="caption" sx={{ color: 'rgba(255,255,255,0.3)', fontSize: 10 }}>
          v1.0.0 · RADINFO © 2024
        </Typography>
      </Box>
    </Drawer>
  );
}
