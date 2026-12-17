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

export const darkTheme = createTheme({
  palette: {
    mode: 'dark',
    ...radPalette,
    primary:   { main: '#3B8FE8', light: '#5BA3F0', dark: '#2870C4', contrastText: '#FFFFFF' },
    background: { default: '#0E1520', paper: '#162032' },
    text: { primary: '#E8EDF3', secondary: '#94A3B8' },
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
          boxShadow: '0 2px 16px rgba(0,0,0,0.4)',
          border: '1px solid rgba(59,143,232,0.12)',
          background: '#162032',
        },
      },
    },
    MuiButton: {
      styleOverrides: {
        root: { borderRadius: 10, textTransform: 'none', fontWeight: 600, padding: '8px 20px' },
      },
    },
    MuiChip: {
      styleOverrides: { root: { borderRadius: 8, fontWeight: 600 } },
    },
    MuiDrawer: {
      styleOverrides: {
        paper: {
          background: 'linear-gradient(180deg, #0A1525 0%, #0E1E35 60%, #162032 100%)',
          color: '#FFFFFF',
          width: 280,
          borderRight: '1px solid rgba(59,143,232,0.15)',
          boxShadow: '4px 0 20px rgba(0,0,0,0.4)',
        },
      },
    },
  },
});
