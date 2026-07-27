from fastapi import FastAPI, Request, HTTPException
import os
import secrets
from supabase import create_client, Client
from dotenv import load_dotenv

load_dotenv()

app = FastAPI(title="Kiwify Webhook & Auth Service")

SUPABASE_URL = os.getenv("SUPABASE_URL")
SUPABASE_SERVICE_ROLE_KEY = os.getenv("SUPABASE_SERVICE_ROLE_KEY")

if not SUPABASE_URL or not SUPABASE_SERVICE_ROLE_KEY:
    print("AVISO: Variáveis de ambiente do Supabase não configuradas no Webhook!")

try:
    supabase: Client = create_client(SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY)
except Exception:
    supabase = None

@app.post("/kiwify-webhook")
async def kiwify_webhook(request: Request):
    try:
        payload = await request.json()
        event_type = payload.get("order_status")
        
        customer = payload.get("Customer", {})
        email = customer.get("email")
        name = customer.get("full_name", "")
        cpf = customer.get("cpf", "")
        phone = customer.get("mobile", "")
        
        if not email:
            return {"status": "ignored", "reason": "No email provided"}
            
        print(f"Recebido evento: {event_type} para {email}")
        
        if event_type == "paid":
            # Gera uma senha complexa e impossível de adivinhar (32 caracteres hex)
            password = secrets.token_hex(16)
            
            try:
                # Criamos o usuário com essa senha inacessível, guardando o CPF
                auth_resp = supabase.auth.admin.create_user({
                    "email": email,
                    "password": password,
                    "email_confirm": True,
                    "user_metadata": {
                        "name": name,
                        "cpf": cpf,
                        "phone": phone,
                        "primeiro_acesso_realizado": False
                    }
                })
                user_id = auth_resp.user.id
                print(f"Novo usuário criado (Venda Direta)! ID: {user_id}")
            except Exception as e:
                print(f"Usuário já existe (Veio da Landing Page). Buscando ID para ativar assinatura...")
                users_list = supabase.auth.admin.list_users()
                user_id = None
                for u in users_list:
                    if u.email == email:
                        user_id = u.id
                        break
                if not user_id:
                    raise Exception(f"Erro fatal: Usuário não criado e não encontrado. Motivo: {e}")
            
            supabase.table("assinaturas").upsert({
                "user_id": user_id,
                "status": "ativo",
                "plano": "mensal"
            }).execute()
            
            return {"status": "success", "message": "Usuário ativado com sucesso."}
            
        elif event_type in ["refunded", "chargeback", "waiting_payment", "canceled"]:
            users_list = supabase.auth.admin.list_users()
            user_id = None
            for u in users_list:
                if u.email == email:
                    user_id = u.id
                    break
            if user_id:
                supabase.table("assinaturas").upsert({
                    "user_id": user_id,
                    "status": "cancelado",
                    "plano": "mensal"
                }).execute()
                print(f"Assinatura cancelada para: {email}")
                return {"status": "success", "message": "Assinatura cancelada."}
            
        return {"status": "ignored", "reason": "Event type not processed or unknown"}
        
    except Exception as e:
        print(f"Erro no webhook: {e}")
        raise HTTPException(status_code=500, detail=str(e))

@app.post("/primeiro-acesso")
async def primeiro_acesso(request: Request):
    try:
        data = await request.json()
        email = data.get("email", "").strip()
        nova_senha = data.get("password", "")
        
        if not email or not nova_senha:
            raise HTTPException(status_code=400, detail="E-mail e Nova Senha são obrigatórios.")
            
        users_list = supabase.auth.admin.list_users()
        target_user = None
        for u in users_list:
            if u.email == email:
                target_user = u
                break
                
        if not target_user:
            raise HTTPException(status_code=404, detail="E-mail não encontrado no sistema. Você efetuou a compra?")
            
        metadata = target_user.user_metadata
        # Segurança: Garante que a pessoa não mude a senha de alguém que já fez o primeiro acesso
        if metadata.get("primeiro_acesso_realizado") is True:
            raise HTTPException(status_code=403, detail="Este e-mail já realizou o primeiro acesso e definiu uma senha. Use a tela de login normal.")
            
        # Atualiza a senha e marca como realizado
        supabase.auth.admin.update_user_by_id(
            target_user.id,
            {
                "password": nova_senha,
                "user_metadata": {**metadata, "primeiro_acesso_realizado": True}
            }
        )
        
        return {"status": "success", "message": "Senha atualizada com sucesso!"}
        
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8050)
