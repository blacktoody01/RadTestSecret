import { createTheme, type PaletteOptions } from '@mui/material/styles';

const radPalette: PaletteOptions = {
  primary:   { main: '#004C99', light: '#3370B3', dark: '#003570', contrastText: '#FFFFFF' },
  secondary: { main: '#8D522B', light: '#A97050', dark: '#6B3D1E', contrastText: '#FFFFFF' },
  success:   { main: '#0B8F6E', light: '#12B58A', dark: '#086B52', contrastText: '#FFFFFF' },
  warning:   { main: '#C47D00', light: '#F0A020', dark: '#9A6200', contrastText: '#FFFFFF' },
  error:     { main: '#C62828', light: '#E53935', dark: '#9C1C1C', contrastText: '#FFFFFF' },
  info:      { main: '#0277BD', light: '#0390E0', dark: '#015A8E', contrastText: '#FFFFFF' },
};

export const lightTheme = createTheme({
  palette: {
    mode: 'light',
    ...radPalette,
    background: { default: '#F0F4F8', paper: '#FFFFFF' },
    text: { primary: '#1A2530', secondary: '#4A5568' },
  },
  typography: {
    fontFamily: '"Roboto", "Inter", "Segoe UI", sans-serif',
    h4: { fontWeight: 700, letterSpacing: '-0.5px' },
    h5: { fontWeight: 600 },
    h6: { fontWeight: 600 },
    subtitle1: { fontWeight: 500 },
  },
  shape: { borderRadius: 14 },
  components: {
    MuiCard: {
      styleOverrides: {
        root: {
          borderRadius: 16,
          boxShadow: '0 2px 12px rgba(0,0,0,0.06)',
          border: '1px solid rgba(0,76,153,0.08)',
        },
      },
    },
    MuiButton: {
      styleOverrides: {
        root: { borderRadius: 10, textTransform: 'none', fontWeight: 600, padding: '8px 20px' },
        contained: {
          '&.MuiButton-containedPrimary': {
            background: 'linear-gradient(135deg, #004C99 0%, #0062C4 100%)',
            '&:hover': { background: 'linear-gradient(135deg, #003570 0%, #004C99 100%)' },
          },
        },
      },
    },
    MuiChip: {
      styleOverrides: { root: { borderRadius: 8, fontWeight: 600 } },
    },
    MuiDrawer: {
      styleOverrides: {
        paper: {
          background: 'linear-gradient(180deg, #003570 0%, #004C99 60%, #0062C4 100%)',
          color: '#FFFFFF',
          width: 280,
          borderRight: 'none',
          boxShadow: '4px 0 20px rgba(0,0,0,0.15)',
        },
      },
    },
    MuiTextField: {
      styleOverrides: {
        root: {
          '& .MuiOutlinedInput-root': { borderRadius: 10 },
        },
      },
    },
    MuiTableCell: {
      styleOverrides: {
        head: { fontWeight: 700, backgroundColor: 'rgba(0,76,153,0.05)' },
      },
    },
  },
});

/**
 * Tema escuro "Kali": preto, azul do Kali (#367BF0), fonte monoespaçada, cantos retos e
 * bordas finas — o painel inteiro com cara de terminal.
 */
export const kali = {
  bg: '#07090C',
  panel: '#0D1117',
  panelHead: '#0A0E14',
  line: '#1B2330',
  blue: '#367BF0',
  cyan: '#23D5FF',
  green: '#3CFF6B',
  red: '#FF3B4F',
  yellow: '#FFCC33',
  magenta: '#D36BFF',
  orange: '#FF7A3B',
  text: '#C9D1D9',
  dim: '#5B6675',
  mono: '"JetBrains Mono", "Fira Code", "Cascadia Code", Consolas, monospace',
};

export const darkTheme = createTheme({
  palette: {
    mode: 'dark',
    ...radPalette,
    primary:   { main: kali.blue, light: '#5E97F5', dark: '#2459B8', contrastText: '#FFFFFF' },
    success:   { main: '#1FCF5A', light: kali.green, dark: '#139A40', contrastText: '#000000' },
    warning:   { main: '#E6B422', light: kali.yellow, dark: '#A88214', contrastText: '#000000' },
    error:     { main: '#E5354A', light: kali.red, dark: '#A8202F', contrastText: '#FFFFFF' },
    info:      { main: '#1BB4D8', light: kali.cyan, dark: '#13809A', contrastText: '#000000' },
    background: { default: kali.bg, paper: kali.panel },
    text: { primary: kali.text, secondary: '#8B95A3' },
    divider: kali.line,
  },
  typography: {
    fontFamily: kali.mono,
    fontSize: 13,
    h4: { fontWeight: 700, letterSpacing: '1px' },
    h5: { fontWeight: 600, letterSpacing: '0.5px' },
    h6: { fontWeight: 600 },
    subtitle1: { fontWeight: 500 },
  },
  shape: { borderRadius: 4 },
  components: {
    MuiCssBaseline: {
      styleOverrides: {
        body: { background: kali.bg, color: kali.text },
        '::-webkit-scrollbar-thumb': { background: '#1F2A3A' },
        '::selection': { background: 'rgba(54,123,240,0.45)', color: '#FFFFFF' },
      },
    },
    MuiPaper: {
      styleOverrides: { root: { backgroundImage: 'none' } },
    },
    MuiCard: {
      styleOverrides: {
        root: {
          borderRadius: 4,
          boxShadow: 'none',
          border: `1px solid ${kali.line}`,
          background: kali.panel,
        },
      },
    },
    MuiButton: {
      styleOverrides: {
        root: { borderRadius: 3, textTransform: 'none', fontWeight: 600, padding: '7px 18px', letterSpacing: '0.3px' },
        contained: { boxShadow: '0 0 0 1px rgba(54,123,240,0.4), 0 0 12px rgba(54,123,240,0.25)' },
      },
    },
    MuiChip: {
      styleOverrides: { root: { borderRadius: 3, fontWeight: 700 } },
    },
    MuiOutlinedInput: {
      styleOverrides: {
        root: { background: '#05070A' },
        notchedOutline: { borderColor: kali.line },
      },
    },
    MuiTableCell: {
      styleOverrides: {
        root: { borderBottom: '1px solid #121922' },
        head: { color: '#8B95A3', textTransform: 'uppercase', fontSize: 11, letterSpacing: '1px' },
      },
    },
    MuiAppBar: {
      styleOverrides: { root: { backgroundImage: 'none' } },
    },
    MuiDrawer: {
      styleOverrides: {
        paper: {
          background: '#05070A',
          color: '#FFFFFF',
          width: 280,
          borderRight: `1px solid ${kali.line}`,
          boxShadow: 'none',
        },
      },
    },
  },
});
