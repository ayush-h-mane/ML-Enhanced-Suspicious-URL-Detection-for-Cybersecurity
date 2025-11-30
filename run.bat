@echo off
echo -----------------------------------------
echo   URL Detection Project - Auto Runner
echo -----------------------------------------

echo.
echo Activating environment...
call conda activate base

echo.
echo Installing requirements...
pip install -r requirements.txt

echo.
echo Training model...
python train_model.py

echo.
echo Starting Streamlit App...
streamlit run app.py

pause
