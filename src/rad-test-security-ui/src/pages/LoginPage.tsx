import { useState } from 'react';
import { Box, TextField, Button, Typography, Alert } from '@mui/material';
import { AccountCircle as UserIcon } from '@mui/icons-material';
import { authApi } from '../api/apiClient';

interface LoginPageProps {
  onLogin: (token: string, usuario: { email: string; nome: string; papel: string }) => void;
}

export function LoginPage({ onLogin }: LoginPageProps) {
  const [edtEmail, setEdtEmail] = useState('admin@radinfo.com.br');
  const [edtSenha, setEdtSenha] = useState(import.meta.env.VITE_DEV_SENHA ?? '');
  const [erro, setErro] = useState('');
  const [loading, setLoading] = useState(false);

  const fnLogin = async () => {
    setErro('');
    setLoading(true);
    try {
      const { data } = await authApi.login(edtEmail.trim(), edtSenha);
      sessionStorage.setItem('rts_token', data.token);
      onLogin(data.token, { email: data.email, nome: data.nome, papel: data.papel });
    } catch (err: unknown) {
      const axiosErr = err as { response?: { data?: { erro?: string }; status?: number }; message?: string };
      const msgApi = axiosErr.response?.data?.erro;
      if (axiosErr.response?.status === 401)
        setErro(msgApi || 'Credenciais inválidas.');
      else if (msgApi)
        setErro(msgApi);
      else
        setErro('API ou SQL Server indisponíveis. Confira localhost:5189 e o serviço SQL Server (SQLTESTE2022).');
    } finally {
      setLoading(false);
    }
  };

  return (
    <Box sx={{
      minHeight: '100vh', display: 'flex', alignItems: 'center', justifyContent: 'center',
      background: 'linear-gradient(135deg, #003570 0%, #004C99 60%, #0062C4 100%)',
    }}>
      <Box sx={{
        background: '#fff', borderRadius: 4, p: 5, width: 400,
        boxShadow: '0 20px 60px rgba(0,0,0,0.3)',
      }}>
        <Box sx={{ textAlign: 'center', mb: 4 }}>
          <Box sx={{
            width: 56, height: 56, borderRadius: 3, margin: '0 auto 16px',
            background: 'linear-gradient(135deg, #004C99, #0062C4)',
            display: 'flex', alignItems: 'center', justifyContent: 'center',
          }}>
            <UserIcon sx={{ color: '#fff', fontSize: 28 }} />
          </Box>
          <Typography variant="h5" color="primary" sx={{ fontWeight: 800 }}>RAD RadTestSecurity</Typography>
          <Typography variant="body2" color="text.secondary">Segurança e performance</Typography>
        </Box>
        {erro && <Alert severity="error" sx={{ mb: 2, borderRadius: 2 }}>{erro}</Alert>}
        <Box sx={{ display: 'flex', flexDirection: 'column', gap: 2 }}>
          <TextField
            id="edtEmail"
            label="Email"
            type="email"
            value={edtEmail}
            onChange={(e) => setEdtEmail(e.target.value)}
            fullWidth
          />
          <TextField
            id="edtSenha"
            label="Senha"
            type="password"
            value={edtSenha}
            onChange={(e) => setEdtSenha(e.target.value)}
            onKeyDown={(e) => e.key === 'Enter' && fnLogin()}
            fullWidth
          />
          <Button
            id="btnLogin"
            variant="contained"
            onClick={fnLogin}
            disabled={loading || !edtEmail || !edtSenha}
            sx={{ py: 1.4 }}
          >
            {loading ? 'Entrando...' : 'Entrar'}
          </Button>
        </Box>
        <Typography variant="caption" color="text.secondary" sx={{ display: 'block', textAlign: 'center', mt: 3 }}>
          Único usuário no banco: admin@radinfo.com.br
        </Typography>
        <Typography variant="caption" color="text.secondary" sx={{ display: 'block', textAlign: 'center', mt: 0.5 }}>
          RADINFO © 2026 · RAD RadTestSecurity v1.0
        </Typography>
      </Box>
    </Box>
  );
}
