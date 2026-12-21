import { themeQuartz, colorSchemeDarkBlue } from 'ag-grid-community';
import { kali } from './radTheme';

/** AG Grid no tema claro (cabeçalho azul RADINFO). */
export const grdThemeClaro = themeQuartz.withParams({
  headerBackgroundColor: '#1a4a8a',
  headerTextColor: '#ffffff',
  fontFamily: 'Roboto, Inter, sans-serif',
});

/** AG Grid no tema Kali: fundo preto, linhas finas, fonte mono, cabeçalho azul Kali. */
export const grdThemeKali = themeQuartz.withPart(colorSchemeDarkBlue).withParams({
  backgroundColor: kali.panel,
  foregroundColor: kali.text,
  oddRowBackgroundColor: '#0A0E14',
  headerBackgroundColor: '#0F1F3A',
  headerTextColor: '#FFFFFF',
  borderColor: kali.line,
  rowHoverColor: 'rgba(54,123,240,0.10)',
  selectedRowBackgroundColor: 'rgba(54,123,240,0.20)',
  accentColor: kali.blue,
  checkboxCheckedBackgroundColor: kali.blue,
  wrapperBorderRadius: 4,
  fontFamily: kali.mono,
  fontSize: 12.5,
});
