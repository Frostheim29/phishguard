import { useEffect, useState } from 'react'
import { supabase } from './supabase'

type AuthMode = 'login' | 'signup' | 'forgot' | 'updatePassword'

export function AuthPanel({
  recoveryMode = false,
  onRecoveryComplete,
}: {
  recoveryMode?: boolean
  onRecoveryComplete?: () => void
}) {
  const [mode, setMode] = useState<AuthMode>(
  recoveryMode ? 'updatePassword' : 'login',
)
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [message, setMessage] = useState('')
  const [busy, setBusy] = useState(false)

  useEffect(() => {
  if (recoveryMode) {
    setMode('updatePassword')
    setMessage('Enter your new password below.')
  }
}, [recoveryMode])

  // Detect when the user opens a password recovery link.
  useEffect(() => {
    const {
      data: { subscription },
    } = supabase.auth.onAuthStateChange((event) => {
      if (event === 'PASSWORD_RECOVERY') {
        setMode('updatePassword')
        setMessage('Enter your new password below.')
      }
    })

    return () => subscription.unsubscribe()
  }, [])

  async function submit(event: React.FormEvent) {
    event.preventDefault()
    setMessage('')
    setBusy(true)

    try {
      if (mode === 'signup') {
        const { data, error } = await supabase.auth.signUp({
          email,
          password,
        })
        if (error) throw error

        setMessage(
          data.session
            ? 'Account created successfully.'
            : 'Account created. Check your email to confirm your account.',
        )
      } else if (mode === 'login') {
        const { error } = await supabase.auth.signInWithPassword({
          email,
          password,
        })
        if (error) throw error
        setMessage('Signed in successfully.')
      } else if (mode === 'forgot') {
        const { error } = await supabase.auth.resetPasswordForEmail(
          email,
          {
            redirectTo: window.location.origin,
          },
        )
        if (error) throw error

        setMessage(
          'If an account exists for this email, a password reset link has been sent. Check your inbox and spam folder.',
        )
      } else if (mode === 'updatePassword') {
        const { error } = await supabase.auth.updateUser({
          password,
        })
        if (error) throw error

        setPassword('')
        setMode('login')
        setMessage('Password updated successfully. You can now sign in.')
        onRecoveryComplete?.()
      }
    } catch (error) {
      setMessage(
        error instanceof Error ? error.message : 'Authentication failed.',
      )
    } finally {
      setBusy(false)
    }
  }

  async function googleLogin() {
    setMessage('')
    setBusy(true)

    const { error } = await supabase.auth.signInWithOAuth({
      provider: 'google',
      options: {
        redirectTo: window.location.origin,
      },
    })

    if (error) {
      setMessage(error.message)
      setBusy(false)
    }
  }

  const title =
    mode === 'signup'
      ? 'Create your account'
      : mode === 'forgot'
        ? 'Reset your password'
        : mode === 'updatePassword'
          ? 'Choose a new password'
          : 'Welcome back'

  return (
    <section className="auth-panel">
      <h2>{title}</h2>

      <p>
        {mode === 'forgot'
          ? 'Enter your registered email address to receive a password reset link.'
          : mode === 'updatePassword'
            ? 'Enter a new password for your PhishGuard account.'
            : 'Sign in to access your private PhishGuard scan history.'}
      </p>

      {(mode === 'login' || mode === 'signup') && (
        <>
          <button
            type="button"
            className="secondary"
            onClick={() => void googleLogin()}
            disabled={busy}
          >
            Continue with Google
          </button>

          <div className="auth-divider">or use your email</div>
        </>
      )}

      <form onSubmit={submit}>
        {mode !== 'updatePassword' && (
          <>
            <label htmlFor="auth-email">Email address</label>
            <input
              id="auth-email"
              type="email"
              value={email}
              onChange={event => setEmail(event.target.value)}
              autoComplete="email"
              required
            />
          </>
        )}

        {mode !== 'forgot' && (
          <>
            <label htmlFor="auth-password">
              {mode === 'updatePassword' ? 'New password' : 'Password'}
            </label>

            <input
              id="auth-password"
              type="password"
              value={password}
              onChange={event => setPassword(event.target.value)}
              autoComplete={
                mode === 'login' ? 'current-password' : 'new-password'
              }
              minLength={6}
              required
            />
          </>
        )}

        <button className="primary" type="submit" disabled={busy}>
          {busy
            ? 'Please wait…'
            : mode === 'signup'
              ? 'Create account'
              : mode === 'forgot'
                ? 'Send reset link'
                : mode === 'updatePassword'
                  ? 'Update password'
                  : 'Sign in'}
        </button>
      </form>

      {message && (
        <p className="auth-message" role="status">
          {message}
        </p>
      )}

      {mode === 'login' && (
        <button
          type="button"
          className="text"
          onClick={() => {
            setMode('forgot')
            setMessage('')
          }}
        >
          Forgot password?
        </button>
      )}

      {mode === 'forgot' && (
        <button
          type="button"
          className="text"
          onClick={() => {
            setMode('login')
            setMessage('')
          }}
        >
          Back to sign in
        </button>
      )}

      {(mode === 'login' || mode === 'signup') && (
        <button
          type="button"
          className="text"
          onClick={() => {
            setMode(mode === 'login' ? 'signup' : 'login')
            setMessage('')
          }}
        >
          {mode === 'login'
            ? 'New here? Create an account'
            : 'Already registered? Sign in'}
        </button>
      )}
    </section>
  )
}
