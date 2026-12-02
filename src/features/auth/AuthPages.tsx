import { useState, type ReactNode } from "react";
import { useForm } from "react-hook-form";
import { zodResolver } from "@hookform/resolvers/zod";
import { z } from "zod";
import { Link, useNavigate } from "react-router-dom";
import { Eye, EyeOff, Shield } from "lucide-react";
import { api } from "@/services/adapters";
import { useAuth } from "@/app/providers";
import { FormField, Spinner } from "@/components/ui";
import { isDemoMode, modeText } from "@/lib/demo/mode";

const loginSchema = z.object({ email: z.string().email("Enter a valid email"), password: z.string().min(8, "At least 8 characters"), remember: z.boolean().optional() });
const regSchema = loginSchema.extend({ name: z.string().min(2, "Enter your name") });

function Split({ title, children }: { title: string; children: ReactNode }) {
  return (
    <div className="grid min-h-full md:grid-cols-2">
      <div className="hidden flex-col justify-center bg-elevated p-12 md:flex"><Shield size={36} className="text-brand" aria-hidden /><h2 className="mt-4 text-[24px] font-semibold">Secure → Scan → Understand → Prioritize → Remediate → Govern → Deploy</h2>{isDemoMode() && <p className="mt-2 text-muted">Demo build: all data is mock data.</p>}</div>
      <div className="flex items-center justify-center p-6"><div className="w-full max-w-sm space-y-4"><h1 className="text-[22px] font-semibold">{title}</h1>{children}</div></div>
    </div>
  );
}
function DemoEntry() {
  if (!isDemoMode()) return null;
  const nav = useNavigate(); const { setUser } = useAuth();
  return <div className="rounded-lg border border-info/40 bg-info/10 p-3 text-[13px]"><p className="mb-2 text-info">Demo access: no real account, no backend.</p>
    <button type="button" className="btn btn-primary w-full" onClick={async () => { setUser(await api.auth.demoLogin("Security Analyst")); nav("/app/dashboard"); }}>Enter Demo Workspace</button></div>;
}
function PasswordField({ reg, error }: { reg: object; error?: string }) {
  const [show, setShow] = useState(false);
  return <FormField id="password" label="Password" error={error}><div className="relative"><input id="password" type={show ? "text" : "password"} className="input pr-10" aria-invalid={!!error} aria-describedby={error ? "password-err" : undefined} autoComplete="current-password" {...reg} /><button type="button" aria-label={show ? "Hide password" : "Show password"} className="absolute right-2 top-2 text-muted" onClick={() => setShow(!show)}>{show ? <EyeOff size={16} /> : <Eye size={16} />}</button></div></FormField>;
}

export function LoginPage() {
  const nav = useNavigate(); const { setUser } = useAuth(); const [err, setErr] = useState<string>();
  const { register, handleSubmit, formState: { errors, isSubmitting } } = useForm<z.infer<typeof loginSchema>>({ resolver: zodResolver(loginSchema) });
  return (
    <Split title="Sign in">
      {err && <div role="alert" className="rounded-lg border border-danger/40 bg-danger/10 p-2 text-danger">{err}</div>}
      <form className="space-y-3" onSubmit={handleSubmit(async (v) => { try { setErr(undefined); setUser(await api.auth.login(v.email, v.password)); nav("/app/dashboard"); } catch (e) { setErr((e as Error).message); } })} noValidate>
        <FormField id="email" label="Email" error={errors.email?.message}><input id="email" className="input" type="email" aria-invalid={!!errors.email} aria-describedby={errors.email ? "email-err" : undefined} {...register("email")} /></FormField>
        <PasswordField reg={register("password")} error={errors.password?.message} />
        <label className="flex items-center gap-2 text-[13px]"><input type="checkbox" {...register("remember")} />Remember me</label>
        <button className="btn btn-primary w-full" disabled={isSubmitting}>{isSubmitting && <Spinner />}Sign in</button>
      </form>
      <DemoEntry /><p className="text-[13px] text-muted">No account? <Link className="text-brand" to="/register">Register</Link> · <Link className="text-brand" to="/forgot-password">Forgot password</Link></p>
    </Split>
  );
}
export function RegisterPage() {
  const nav = useNavigate(); const { setUser } = useAuth(); const [err, setErr] = useState<string>();
  const { register, handleSubmit, formState: { errors, isSubmitting } } = useForm<z.infer<typeof regSchema>>({ resolver: zodResolver(regSchema) });
  return (
    <Split title="Create account">
      {err && <div role="alert" className="rounded-lg border border-danger/40 bg-danger/10 p-2 text-danger">{err}</div>}
      <form className="space-y-3" onSubmit={handleSubmit(async (v) => { try { setErr(undefined); setUser(await api.auth.register(v.name, v.email, v.password)); nav("/app/dashboard"); } catch (e) { setErr((e as Error).message); } })} noValidate>
        <FormField id="name" label="Name" error={errors.name?.message}><input id="name" className="input" aria-describedby={errors.name ? "name-err" : undefined} {...register("name")} /></FormField>
        <FormField id="email" label="Email" error={errors.email?.message}><input id="email" className="input" type="email" aria-describedby={errors.email ? "email-err" : undefined} {...register("email")} /></FormField>
        <PasswordField reg={register("password")} error={errors.password?.message} />
        <button className="btn btn-primary w-full" disabled={isSubmitting}>{isSubmitting && <Spinner />}Create account</button>
      </form>
      <DemoEntry /><p className="text-[13px] text-muted">Have an account? <Link className="text-brand" to="/login">Sign in</Link></p>
    </Split>
  );
}
export function ForgotPage() {
  const [sent, setSent] = useState(false);
  return <Split title="Reset password">{sent ? <p role="status" className="text-muted">{modeText("Demo mode: no email is sent.", "If the address exists, a reset link has been sent.")}</p> : <form className="space-y-3" onSubmit={(e) => { e.preventDefault(); setSent(true); }}><FormField id="email" label="Email"><input id="email" type="email" required className="input" /></FormField><button className="btn btn-primary w-full">Send reset link</button></form>}<Link className="text-brand" to="/login">Back to sign in</Link></Split>;
}
